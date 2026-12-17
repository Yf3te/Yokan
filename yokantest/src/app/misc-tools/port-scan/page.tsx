'use client';

import React, { useState, useEffect, useRef, useCallback } from 'react';
import {
  Card, Button, Input, Select, Space, Empty, Tag, Progress, App,
  Row, Col, Table, Badge, Typography, Switch
} from 'antd';
import {
  PlayCircleOutlined, ThunderboltOutlined, AimOutlined,
  CheckCircleOutlined, LoadingOutlined, ClockCircleOutlined,
  GlobalOutlined, DatabaseOutlined, SafetyOutlined,
  DownloadOutlined, CopyOutlined, SettingOutlined,
  SyncOutlined, StopOutlined, HeartOutlined, KeyOutlined,
  SendOutlined
} from '@ant-design/icons';
import { useRouter } from 'next/navigation';
import { usePersistentStateEx, useToolState } from '@/hooks/usePersistentState';
import { useGlobalPolling } from '@/hooks/useGlobalPolling';
import { persistentSet } from '@/utils/persistentCache';
import { getApiBaseUrl } from '@/utils/apiConfig';
import apiService from '@/app/api/apiService';
import { useTaskManager, TaskStatus } from '@/contexts/TaskManagerContext';
import { MiscConfigButton, MiscResultsWorkspace } from '@/components/layout/MiscResultsWorkspace';
import YokanVirtualTable from '@/components/YokanVirtualTable';
import { copyTextToClipboard } from '@/utils/clipboard';
import { useBufferedResultPersistence } from '@/hooks/useBufferedResultPersistence';

const { TextArea } = Input;
const { Option } = Select;
const { Text } = Typography;

// 端口扫描结果类型
interface PortScanResult {
  ip: string;
  port: number;
  status: string;
  service: string;
  version?: string | number;
  banner?: string;
  detection_source?: string;
  protocol: string;
  latency: number;
}

// 扫描统计类型
interface ScanStats {
  total_targets: number;
  total_ports: number;
  open_ports: number;
  scan_rate: string;
  elapsed: string;
  ip_stats: Record<string, number>;
  service_stats: Record<string, number>;
  top_open_ports: Array<{ Port: number; Count: number }>;
}

// 预设模式类型
interface ScanPreset {
  key: string;
  name: string;
  port_count: number;
  ports: string;
}

// 扫描进度类型
interface ScanProgress {
  currentTarget: string;
  scannedCount: number;
  totalCount: number;
  startTime: number;
  status: 'idle' | 'scanning' | 'completed' | 'stopped';
}

// 持久化状态类型
interface PortScanState {
  targets: string;
  scanMode: string;
  customPorts: string;
  threads: number;
  timeout: number;
  preCheck: boolean;
  results: PortScanResult[];
  stats: ScanStats | null;
}

const defaultPortScanState: PortScanState = {
  targets: '',
  scanMode: 'top1000',
  customPorts: '',
  threads: 300,
  timeout: 2000,
  preCheck: true,
  results: [],
  stats: null,
};

const defaultPortScanProgress: ScanProgress = {
  currentTarget: '',
  scannedCount: 0,
  totalCount: 0,
  startTime: 0,
  status: 'idle',
};

const getPortResultKey = (item: PortScanResult) => `${item.ip}:${item.port}`;

const isSamePortResult = (a: PortScanResult, b: PortScanResult) => (
  a.ip === b.ip
  && a.port === b.port
  && a.status === b.status
  && a.service === b.service
  && a.version === b.version
  && a.banner === b.banner
  && a.detection_source === b.detection_source
  && a.protocol === b.protocol
  && a.latency === b.latency
);

const mergePortResults = (current: PortScanResult[], incoming: PortScanResult[]) => {
  if (!incoming.length) return current;

  const resultMap = new Map(current.map((item) => [getPortResultKey(item), item]));
  let changed = false;

  for (const next of incoming) {
    const key = getPortResultKey(next);
    const existing = resultMap.get(key);
    if (!existing) {
      resultMap.set(key, next);
      changed = true;
      continue;
    }

    const merged: PortScanResult = {
      ...existing,
      ...next,
      version: next.version || existing.version,
      banner: next.banner || existing.banner,
      detection_source: next.detection_source || existing.detection_source,
    };

    if (!isSamePortResult(existing, merged)) {
      resultMap.set(key, merged);
      changed = true;
    }
  }

  return changed ? Array.from(resultMap.values()) : current;
};

export default function PortScanPage() {
  const router = useRouter();
  const { message } = App.useApp();
  const { addTask, updateTask } = useTaskManager();
  const taskManagerIdRef = useRef<string | null>(null);

  // 🔥 使用持久化状态
  const { state, updateField, updateFields } = useToolState<PortScanState>(
    'port-scan',
    defaultPortScanState,
    { driver: 'indexeddb', debounceMs: 800, compress: true, stripKeys: ['results'] }
  );
  
  // 非持久化状态（运行时状态）
  const { polling: scanning, taskId: pollingTaskId, start: startGlobalPoll, stop: stopGlobalPoll, setPollFn } = useGlobalPolling('port-scan', { interval: 1000 });
  const [presets, setPresets] = useState<ScanPreset[]>([]);
  const [elapsed, setElapsed] = useState('');
  const [selectedRowKeys, setSelectedRowKeys] = useState<React.Key[]>([]);
  const [bruteLinkEnabled, setBruteLinkEnabled] = useState(true);
  const [results, setResults] = useState<PortScanResult[]>([]);
  const resultsRef = useRef<PortScanResult[]>([]);
  const restoredResultsRef = useRef(false);

  // 🔥 异步任务状态
  const [taskId, setTaskId, , taskIdMeta] = usePersistentStateEx<string | null>(
    'yokan:port-scan:lastTaskId',
    null,
    { driver: 'indexeddb', debounceMs: 0 }
  );
  const [taskStatus, setTaskStatus, , taskStatusMeta] = usePersistentStateEx<string>(
    'yokan:port-scan:taskStatus',
    'idle',
    { driver: 'indexeddb', debounceMs: 0 }
  );
  const [resultCursor, setResultCursor] = usePersistentStateEx<number>(
    'yokan:port-scan:resultCursor',
    0,
    { driver: 'indexeddb', debounceMs: 0 }
  );
  const lastSinceRef = useRef<number>(resultCursor);
  const resultPersistence = useBufferedResultPersistence<PortScanResult>({
    storageKey: 'misc-tool-results:port-scan',
    taskId,
    chunkFlushCount: 100,
    chunkFlushMs: 5000,
  });

  // 实时进度状态
  const [progress, setProgress] = usePersistentStateEx<ScanProgress>(
    'yokan:port-scan:progress',
    defaultPortScanProgress,
    { driver: 'indexeddb', debounceMs: 300, compress: true }
  );
  const stopScanRef = useRef(false);
  const activeTaskIdRef = useRef<string | number | null>(null);
  const timerRef = useRef<NodeJS.Timeout | null>(null);

  // 加载预设模式和默认配置
  useEffect(() => {
    loadPresets();
    loadDefaultConfig();
    return () => {
      if (timerRef.current) clearInterval(timerRef.current);
    };
  }, []);

  useEffect(() => {
    lastSinceRef.current = resultCursor;
  }, [resultCursor]);

  useEffect(() => {
    resultsRef.current = results;
  }, [results]);

  useEffect(() => {
    const currentTaskId = taskId || (scanning ? pollingTaskId : undefined);
    if (currentTaskId && (taskStatus === 'running' || scanning)) {
      activeTaskIdRef.current = currentTaskId;
    } else if (!scanning && taskStatus !== 'running') {
      activeTaskIdRef.current = null;
    }
  }, [pollingTaskId, scanning, taskId, taskStatus]);

  useEffect(() => {
    if (!taskIdMeta.hydrated || !taskStatusMeta.hydrated || restoredResultsRef.current) return;
    restoredResultsRef.current = true;

    const restoreMode = taskStatus === 'running' && taskId ? 'both' : 'final';
    resultPersistence.restore(restoreMode).then((saved) => {
      if (!saved.length) return;
      const restored = mergePortResults([], saved);
      resultsRef.current = restored;
      setResults(restored);
      if (taskStatus === 'running' && lastSinceRef.current === 0) {
        lastSinceRef.current = restored.length;
        setResultCursor(restored.length);
      }
    }).catch(() => {});
  }, [resultPersistence.restore, setResultCursor, taskId, taskIdMeta.hydrated, taskStatus, taskStatusMeta.hydrated]);

  useEffect(() => {
    if (results.length > 0 && lastSinceRef.current === 0) {
      lastSinceRef.current = results.length;
      setResultCursor(results.length);
    }
  }, [results.length, setResultCursor]);

  // 🔥 增量拉取扫描结果（全局轮询函数）
  const fetchIncrementalResults = useCallback(async (tid: string | number): Promise<{ done: boolean }> => {
    if (!activeTaskIdRef.current || String(activeTaskIdRef.current) !== String(tid)) {
      return { done: true };
    }

    try {
      const token = localStorage.getItem('token');
      const response = await fetch(
        `${getApiBaseUrl()}/info-gathering/port-scanner/tasks/${tid}/results?since=${lastSinceRef.current}`,
        { headers: { 'Authorization': token ? `Bearer ${token}` : '' } }
      );

      if (!response.ok) return { done: false };

      const data = await response.json();
      if (!activeTaskIdRef.current || String(activeTaskIdRef.current) !== String(tid)) {
        return { done: true };
      }

      if (data.success) {
        const newResults: PortScanResult[] = data.results || [];
        const status = data.status || '';
        const progressVal = data.progress || 0;
        const scannedPorts = data.scanned_ports || 0;
        const totalPorts = data.total_ports || 0;

        if (newResults.length > 0) {
          resultPersistence.appendChunk(newResults, tid);
          const mergedResults = mergePortResults(resultsRef.current, newResults);
          if (mergedResults !== resultsRef.current) {
            resultsRef.current = mergedResults;
            setResults(mergedResults);
          }
        }

        lastSinceRef.current = data.next_since || lastSinceRef.current;
        setResultCursor(lastSinceRef.current);
        setTaskStatus(status);
        setProgress(prev => ({
          ...prev,
          scannedCount: scannedPorts,
          totalCount: totalPorts,
          status: status === 'completed' ? 'completed' : status === 'stopped' ? 'stopped' : 'scanning'
        }));

        if (status === 'completed' || status === 'stopped' || status === 'failed') {
          activeTaskIdRef.current = null;
          await resultPersistence.saveFinal(resultsRef.current, tid);
          if (timerRef.current) { clearInterval(timerRef.current); timerRef.current = null; }
          if (status === 'completed') {
            const totalResults = data.total_results || 0;
            if (taskManagerIdRef.current) {
              updateTask(taskManagerIdRef.current, {
                status: TaskStatus.COMPLETED, progress: 100,
                metadata: { route: '/misc-tools/port-scan', summary: `发现 ${totalResults} 个开放端口` },
              });
            }
            if (totalResults > 0) message.success(`扫描完成，发现 ${totalResults} 个开放端口`);
            else message.info('扫描完成，未发现开放端口');
          } else if (taskManagerIdRef.current) {
            updateTask(taskManagerIdRef.current, {
              status: status === 'failed' ? TaskStatus.FAILED : TaskStatus.CANCELLED,
            });
          }
          return { done: true };
        } else if (taskManagerIdRef.current && progressVal > 0) {
          updateTask(taskManagerIdRef.current, { status: TaskStatus.RUNNING, progress: Math.round(progressVal) });
        }
      }
    } catch (error) {
      console.error('❌ [端口扫描] 增量拉取异常:', error);
    }
    return { done: false };
  }, [message, resultPersistence.appendChunk, resultPersistence.saveFinal, updateTask]);

  // 注册轮询函数（恢复场景需要）
  useEffect(() => { setPollFn(fetchIncrementalResults); }, [fetchIncrementalResults, setPollFn]);

  const loadPresets = async () => {
    // 直接使用硬编码的预设模式（与 port.txt 保持一致）
    const hardcodedPresets: ScanPreset[] = [
      {
        key: 'web',
        name: 'Web端口',
        port_count: 37,
        ports: '80,81,82,83,85,88,443,888,3443,4430,4433,4443,5443,7001,8000,8001,8002,8003,8008,8009,8010,8080,8081,8082,8086,8088,8089,8090,8443,8888,9000,9043,9100,9200,9443,9999,10443'
      },
      {
        key: 'top100',
        name: 'Top100端口',
        port_count: 100,
        ports: '80,23,443,21,22,25,3389,110,445,139,143,53,135,3306,8080,1723,111,5900,8888,81,10000,514,5060,2000,8443,8000,32768,554,1433,49152,2001,8008,49154,5666,5000,5631,49153,8081,2049,88,79,5800,2121,1110,49155,6000,513,990,5357,543,544,5101,389,8009,444,9999,5009,7070,5190,3000,5432,3986,1900,6646,5051,49157,873,1755,2717,4899,9100,82,83,85,888,1521,3443,4430,4433,4443,5443,5985,6379,7001,8001,8002,8003,8010,8082,8086,8088,8089,8090,9000,9043,9200,9443,10443,11211,27017'
      },
      {
        key: 'top1000',
        name: 'Top1000端口',
        port_count: 1000,
        ports: '7,9,11,13,17,19,21,22,23,26,37,38,43,49,51,53,67,69,70,79,80,81,82,83,84,85,86,88,89,102,104,111,113,119,121,123,135,137,138,139,143,161,175,179,199,211,264,311,389,443,444,445,465,500,502,503,512,515,520,548,554,564,587,623,631,636,646,666,771,777,789,800,801,808,853,873,880,888,902,992,993,995,999,1000,1022,1023,1024,1025,1026,1027,1080,1099,1177,1194,1200,1201,1234,1241,1248,1260,1290,1311,1344,1400,1433,1443,1471,1494,1515,1521,1554,1588,1701,1720,1723,1741,1777,1863,1883,1900,1911,1935,1962,1967,1991,2000,2001,2002,2020,2022,2030,2031,2049,2052,2053,2077,2080,2082,2083,2086,2087,2095,2096,2121,2123,2152,2181,2222,2223,2252,2323,2332,2375,2376,2379,2401,2404,2424,2427,2443,2455,2480,2501,2601,2628,3000,3001,3002,3006,3128,3260,3283,3288,3299,3306,3307,3310,3333,3388,3389,3390,3443,3460,3541,3542,3689,3690,3749,3780,4000,4022,4040,4063,4064,4111,4343,4369,4430,4433,4443,4444,4500,4505,4567,4664,4712,4730,4782,4786,4840,4848,4880,4911,4949,5000,5001,5002,5004,5005,5006,5007,5009,5050,5060,5084,5222,5258,5269,5351,5353,5357,5400,5432,5443,5500,5554,5555,5556,5560,5577,5601,5631,5672,5678,5683,5800,5801,5900,5901,5902,5903,5938,5984,5985,5986,6000,6001,6002,6003,6005,6006,6050,6060,6068,6110,6363,6379,6443,6488,6560,6565,6581,6588,6590,6600,6664,6665,6666,6667,6668,6669,6699,6881,6998,7000,7001,7002,7003,7005,7006,7010,7014,7025,7070,7071,7077,7080,7170,7288,7306,7307,7312,7401,7443,7474,7493,7537,7547,7548,7634,7657,7777,7779,7788,7911,8000,8001,8002,8003,8004,8006,8008,8009,8010,8015,8020,8025,8030,8040,8060,8069,8080,8081,8082,8083,8084,8085,8086,8087,8088,8089,8090,8091,8092,8093,8094,8095,8096,8097,8098,8099,8111,8112,8118,8123,8125,8126,8139,8159,8161,8180,8181,8182,8200,8222,8291,8333,8334,8377,8378,8388,8443,8500,8545,8546,8554,8649,8686,8800,8834,8880,8883,8887,8888,8889,8899,8983,8999,9000,9001,9002,9003,9009,9010,9030,9042,9050,9051,9080,9083,9090,9091,9100,9151,9191,9200,9295,9333,9418,9443,9444,9527,9530,9595,9600,9653,9700,9711,9869,9944,9981,9997,9999,10000,10001,10003,10162,10243,10333,10443,10554,11001,11211,11300,11310,12300,12345,13579,14000,14147,14265,16010,16030,16992,16993,17000,18000,18001,18080,18081,18245,18246,19999,20000,20547,20880,22105,22222,23023,23424,25000,25105,25565,27015,27017,28017,28080,29876,30001,32400,33338,33890,37215,37777,41795,45554,49151,49152,49153,49154,49155,50000,50050,50070,50100,51106,52869,55442,55553,55555,60001,60010,60030,60443,61613,61616,62078,64738,8848'
      },
      {
        key: 'rce',
        name: 'RCE端口',
        port_count: 32,
        ports: '21,22,23,80,81,135,139,389,443,445,1099,1433,1521,2375,3306,3389,3873,4446,4899,5432,5900,5985,6379,7001,8000,8080,8089,9000,9200,11211,20880,27017'
      },
      {
        key: 'simple',
        name: '精简端口',
        port_count: 10,
        ports: '21,22,53,80,443,445,1433,3306,3389,8080'
      },
      {
        key: 'all',
        name: '全端口',
        port_count: 65535,
        ports: '1-65535'
      }
    ];
    
    setPresets(hardcodedPresets);
  };

  // 从全局配置加载端口扫描默认值（仅在没有持久化数据时）
  const loadDefaultConfig = async () => {
    try {
      // 🔥 原来打的是 `/api/v1/config`，后端并没有这个路由（直接请求也是 404）。
      // 这段代码要读的是 misc_tools.port_scan_to_brute_force 和 port_scan.default_*，
      // 正是全局配置 /settings/global-config 的结构；顺带改用 apiService，
      // 避免手写 `Bearer ${localStorage.getItem('token')}` 在未登录时拼出 "Bearer null"。
      const data = await apiService.settings.getGlobalConfig();
      if (data?.success && data.data) {
        // 联动开关（任何时候都读取）
        if (data.data.misc_tools?.port_scan_to_brute_force !== undefined) {
          setBruteLinkEnabled(!!data.data.misc_tools.port_scan_to_brute_force);
        }
        // 端口扫描默认值（仅在没有持久化数据时覆盖）
        if (data.data.port_scan && !state.targets && !state.customPorts) {
          const portScanConfig = data.data.port_scan;
          const updates: Partial<PortScanState> = {};
          if (portScanConfig.default_threads && state.threads === 300) updates.threads = portScanConfig.default_threads;
          if (portScanConfig.default_timeout && state.timeout === 2000) updates.timeout = portScanConfig.default_timeout;
          if (portScanConfig.default_mode && state.scanMode === 'top1000') updates.scanMode = portScanConfig.default_mode;
          if (Object.keys(updates).length > 0) updateFields(updates);
        }
      }
    } catch (error) {
      console.error('加载端口扫描配置失败:', error);
    }
  };

  // 更新统计信息
  const updateStats = (allResults: PortScanResult[], targetCount: number) => {
    const ipStats: Record<string, number> = {};
    const serviceStats: Record<string, number> = {};
    const portStats: Record<number, number> = {};
    
    for (const r of allResults) {
      ipStats[r.ip] = (ipStats[r.ip] || 0) + 1;
      if (r.service && r.service !== 'Unknown') {
        serviceStats[r.service] = (serviceStats[r.service] || 0) + 1;
      }
      portStats[r.port] = (portStats[r.port] || 0) + 1;
    }
    
    const topPorts = Object.entries(portStats)
      .map(([port, count]) => ({ Port: parseInt(port), Count: count }))
      .sort((a, b) => b.Count - a.Count)
      .slice(0, 10);
    
    updateField('stats', {
      total_targets: targetCount,
      total_ports: getCurrentPortCount(),
      open_ports: allResults.length,
      scan_rate: '-',
      elapsed: elapsed,
      ip_stats: ipStats,
      service_stats: serviceStats,
      top_open_ports: topPorts
    });
  };

  // 停止扫描
  const handleStopScan = async () => {
    const currentTaskId = taskId || activeTaskIdRef.current;
    stopScanRef.current = true;
    activeTaskIdRef.current = null;
    stopGlobalPoll();
    if (timerRef.current) { clearInterval(timerRef.current); timerRef.current = null; }
    setProgress(prev => ({ ...prev, status: 'stopped' }));
    setTaskStatus('stopped');
    setTaskId(null);
    void resultPersistence.saveFinal(resultsRef.current, currentTaskId);
    message.warning('正在停止扫描...');
    
    // 🔥 调用异步停止API
    if (currentTaskId) {
      try {
        const token = localStorage.getItem('token');
        await fetch(`${getApiBaseUrl()}/info-gathering/port-scanner/tasks/${currentTaskId}/stop`, {
          method: 'POST',
          headers: {
            'Authorization': token ? `Bearer ${token}` : '',
          },
        });
      } catch (error) {
        console.error('停止任务失败:', error);
      }
    }

    if (taskManagerIdRef.current) {
      updateTask(taskManagerIdRef.current, { status: TaskStatus.CANCELLED });
    }
  };

  // 执行扫描 - 🔥 使用异步API实现实时更新
  const handleScan = async () => {
    const targetList = state.targets.split('\n').map(t => t.trim()).filter(t => t);
    if (targetList.length === 0) {
      message.warning('请输入扫描目标');
      return;
    }

    // 重置状态
    const previousTaskId = activeTaskIdRef.current || taskId;
    activeTaskIdRef.current = null;
    stopGlobalPoll();
    if (timerRef.current) { clearInterval(timerRef.current); timerRef.current = null; }
    if (previousTaskId && (scanning || taskStatus === 'running')) {
      try {
        const token = localStorage.getItem('token');
        void fetch(`${getApiBaseUrl()}/info-gathering/port-scanner/tasks/${previousTaskId}/stop`, {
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
    updateFields({ stats: null });
    stopScanRef.current = false;
    setTaskId(null);
    setTaskStatus('');
    lastSinceRef.current = 0;
    setResultCursor(0);

    const startTime = Date.now();
    setProgress({ ...defaultPortScanProgress, startTime, status: 'scanning' });

    timerRef.current = setInterval(() => {
      const seconds = Math.floor((Date.now() - startTime) / 1000);
      const minutes = Math.floor(seconds / 60);
      setElapsed(minutes > 0 ? `${minutes}分${seconds % 60}秒` : `${seconds}秒`);
    }, 1000);

    try {
      const ports = state.scanMode === 'custom' ? state.customPorts : state.scanMode;
      const token = localStorage.getItem('token');

      const response = await fetch(`${getApiBaseUrl()}/info-gathering/port-scanner/async-scan`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': token ? `Bearer ${token}` : '',
        },
        body: JSON.stringify({
          targets: targetList, ports, threads: state.threads,
          timeout: state.timeout, pre_check: state.preCheck, fingerprint: true,
        }),
      });

      const data = await response.json();

      if (data.success && data.task_id) {
        activeTaskIdRef.current = data.task_id;
        setTaskId(data.task_id);
        void persistentSet('yokan:port-scan:lastTaskId', data.task_id);
        setTaskStatus('running');
        startGlobalPoll(data.task_id, fetchIncrementalResults);
        taskManagerIdRef.current = addTask({
          name: '端口扫描', type: 'port-scan',
          metadata: { route: '/misc-tools/port-scan', backendTaskId: data.task_id, taskId: data.task_id },
        });
        globalThis.setTimeout(() => fetchIncrementalResults(data.task_id), 500);
      } else {
        message.error('启动扫描任务失败: ' + (data.message || '未知错误'));
        setProgress(prev => ({ ...prev, status: 'stopped' }));
        if (timerRef.current) { clearInterval(timerRef.current); timerRef.current = null; }
      }
    } catch (error: any) {
      console.error('扫描失败:', error);
      message.error('扫描失败: ' + (error.message || '网络错误'));
      setProgress(prev => ({ ...prev, status: 'stopped' }));
      if (timerRef.current) { clearInterval(timerRef.current); timerRef.current = null; }
    }
  };

  // 复制结果
  const copyResults = async () => {
    const text = results.map((r: PortScanResult) => `${r.ip}:${r.port}`).join('\n');
    const ok = await copyTextToClipboard(text);
    ok ? message.success('已复制到剪贴板') : message.error('复制失败');
  };

  // 导出结果
  const exportResults = () => {
    const csv = [
      'IP,端口,状态,服务,版本,识别来源,Banner,协议,延迟(ms)',
      ...results.map((r: PortScanResult) => [
        `"${r.ip}"`,
        r.port,
        `"${r.status}"`,
        `"${(r.service || '').replace(/"/g, '""')}"`,
        `"${String(r.version || '').replace(/"/g, '""')}"`,
        `"${(getDetectionSourceMeta(r.detection_source).label || '').replace(/"/g, '""')}"`,
        `"${(r.banner || '').replace(/"/g, '""')}"`,
        `"${r.protocol}"`,
        r.latency
      ].join(','))
    ].join('\n');
    
    const blob = new Blob(['\ufeff' + csv], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `port_scan_${new Date().toISOString().slice(0,10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
    message.success('导出成功');
  };

  // 🔥 跳转到目标地址（根据服务类型选择协议）
  const openTarget = (ip: string, port: number, service: string) => {
    const httpServices = ['HTTP', 'HTTP-Alt', 'HTTP-Proxy', 'HTTPS'];
    const isHttps = service === 'HTTPS' || port === 443 || port === 8443;
    const isHttp = httpServices.includes(service) || [80, 8080, 8000, 8888, 3000, 5000].includes(port);
    
    if (isHttps) {
      window.open(`https://${ip}:${port}`, '_blank');
    } else if (isHttp) {
      window.open(`http://${ip}:${port}`, '_blank');
    } else {
      // 非HTTP服务，默认尝试HTTP
      window.open(`http://${ip}:${port}`, '_blank');
    }
  };

  const getDetectionSourceMeta = (source?: string) => {
    const normalized = String(source || '').trim();
    const mapping: Record<string, { label: string; color: string }> = {
      port_default: { label: '端口猜测', color: 'default' },
      banner: { label: 'Banner', color: 'blue' },
      banner_http: { label: 'HTTP头', color: 'geekblue' },
      protocol_probe: { label: '协议握手', color: 'purple' },
      tls_banner: { label: 'TLS Banner', color: 'cyan' },
      tls_http: { label: 'TLS+HTTP', color: 'green' },
      tls_protocol: { label: 'TLS+协议', color: 'gold' },
      tls_certificate: { label: 'TLS证书', color: 'orange' },
    };
    return mapping[normalized] || { label: normalized || '未知', color: 'default' };
  };

  // 发送到密码爆破
  const sendToBruteForce = async (targets: PortScanResult[]) => {
    if (targets.length === 0) {
      message.warning('请选择要爆破的目标');
      return;
    }
    const formattedTargets = targets.map(t => `${t.ip}:${t.port}`).join('\n');
    await persistentSet('yokan:brute-force-targets', formattedTargets);
    message.success(`已发送 ${targets.length} 个目标到密码爆破`);
    router.push('/misc-tools/brute-force');
  };

  // 表格列定义
  const columns = [
    {
      title: 'IP地址',
      dataIndex: 'ip',
      key: 'ip',
      width: 140,
      render: (ip: string, record: PortScanResult) => (
        <a onClick={() => openTarget(ip, record.port, record.service)} style={{ cursor: 'pointer' }}>
          {ip}
        </a>
      )
    },
    {
      title: '端口',
      dataIndex: 'port',
      key: 'port',
      width: 80,
      sorter: (a: PortScanResult, b: PortScanResult) => a.port - b.port,
      render: (port: number, record: PortScanResult) => (
        <Tag color="blue" style={{ cursor: 'pointer' }} onClick={() => openTarget(record.ip, port, record.service)}>
          {port}
        </Tag>
      )
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      width: 70,
      render: (status: string) => (
        <Badge status={status === 'open' ? 'success' : 'default'} text={status === 'open' ? '开放' : status} />
      )
    },
    {
      title: '服务',
      dataIndex: 'service',
      key: 'service',
      width: 120,
      render: (service: string) => (
        <Tag color={getServiceColor(service)}>{service || 'Unknown'}</Tag>
      )
    },
    {
      title: '版本',
      dataIndex: 'version',
      key: 'version',
      width: 140,
      render: (version?: string) => (
        <Text type={version ? undefined : 'secondary'} style={{ fontSize: 12 }}>
          {version || '-'}
        </Text>
      )
    },
    {
      title: '识别来源',
      dataIndex: 'detection_source',
      key: 'detection_source',
      width: 112,
      render: (source?: string) => {
        const meta = getDetectionSourceMeta(source);
        return <Tag color={meta.color}>{meta.label}</Tag>;
      }
    },
    {
      title: 'Banner / 证书线索',
      dataIndex: 'banner',
      key: 'banner',
      width: 280,
      ellipsis: true,
      render: (banner?: string) => (
        <Text
          style={{ fontSize: 12, maxWidth: 260 }}
          ellipsis={banner ? { tooltip: banner } : false}
        >
          {banner || '-'}
        </Text>
      )
    },
    {
      title: '完整地址',
      key: 'address',
      width: 180,
      render: (_: any, record: PortScanResult) => (
        <Space size="small">
          <span>{record.ip}:{record.port}</span>
          <Button
            type="link"
            size="small"
            icon={<GlobalOutlined />}
            onClick={() => openTarget(record.ip, record.port, record.service)}
            data-audit-ignore="true"
            style={{ padding: 0 }}
          >
            访问
          </Button>
        </Space>
      )
    },
    ...(bruteLinkEnabled ? [{
      title: '操作',
      key: 'action',
      width: 70,
      render: (_: any, record: PortScanResult) => (
        <Button
          type="link"
          size="small"
          icon={<KeyOutlined />}
          onClick={() => sendToBruteForce([record])}
          data-audit-ignore="true"
          style={{ padding: 0 }}
        >
          爆破
        </Button>
      )
    }] : [])
  ];

  // 服务颜色映射
  const getServiceColor = (service: string) => {
    const colors: Record<string, string> = {
      'HTTP': 'green', 'HTTPS': 'green', 'HTTP-Alt': 'green', 'HTTP-Proxy': 'green',
      'SSH': 'blue', 'FTP': 'orange', 'Telnet': 'red',
      'MySQL': 'purple', 'PostgreSQL': 'purple', 'MSSQL': 'purple', 'Oracle': 'purple',
      'Redis': 'magenta', 'MongoDB': 'magenta', 'Elasticsearch': 'magenta',
      'RDP': 'cyan', 'VNC': 'cyan', 'SMB': 'gold'
    };
    return colors[service] || 'default';
  };

  // 获取当前模式的端口数量
  const getCurrentPortCount = () => {
    if (state.scanMode === 'custom') {
      return state.customPorts.split(',').length;
    }
    const preset = presets.find(p => p.key === state.scanMode);
    return preset?.port_count || 0;
  };

  const targetCount = state.targets
    .split('\n')
    .map((item) => item.trim())
    .filter(Boolean).length;


  return (
    <MiscResultsWorkspace
      title="端口扫描"
      meta={
        <>
          <span>模式 {state.scanMode}</span>
          <span>目标 {targetCount}</span>
          <span>{scanning ? `扫描 ${progress.scannedCount}/${progress.totalCount || 0}` : `开放 ${results.length}`}</span>
        </>
      }
      badges={
        <Tag color={scanning ? 'processing' : progress.status === 'completed' ? 'success' : progress.status === 'stopped' ? 'warning' : 'default'}>
          {scanning ? '运行中' : progress.status === 'completed' ? '完成' : progress.status === 'stopped' ? '已停止' : '待命'}
        </Tag>
      }
      configTitle="扫描配置"
      configWidth={420}
      className="misc-tool-workspace-main"
      config={
        <Card
            title={<><SettingOutlined /> 扫描配置</>}
            size="small"
            className="port-scan-card"
            style={{
              minHeight: 0,
              display: 'flex',
              flexDirection: 'column'
            }}
            styles={{
              header: { padding: '8px 12px' },
              body: {
                flex: 1,
                overflow: 'auto',
                padding: '12px',
                scrollbarWidth: 'thin',
                scrollbarColor: 'rgba(128,128,128,0.3) transparent'
              }
            }}
          >
            {/* 扫描模式和测活 */}
            <div style={{ marginBottom: 12 }}>
              <div className="port-scan-mode-row">
                <div className="tool-sidebar-field">
                  <Text style={{ display: 'block', marginBottom: 4, fontSize: 13 }}>
                    <ThunderboltOutlined /> 扫描模式
                  </Text>
                  <Select
                    value={state.scanMode}
                    onChange={(v) => updateField('scanMode', v)}
                    style={{ width: '100%' }}
                    size="small"
                    className="misc-plain-select"
                  >
                    {presets.map(preset => (
                      <Option key={preset.key} value={preset.key}>
                        {preset.name}
                      </Option>
                    ))}
                    <Option value="custom">自定义端口</Option>
                  </Select>
                </div>
                <div className="port-scan-toggle-field">
                  <Text style={{ display: 'block', marginBottom: 4, fontSize: 13 }}>
                    <HeartOutlined /> 测活
                  </Text>
                  <div className="port-scan-toggle-control">
                    <Switch
                      checked={state.preCheck}
                      onChange={(v) => updateField('preCheck', v)}
                      checkedChildren="开"
                      unCheckedChildren="关"
                      size="small"
                    />
                  </div>
                </div>
              </div>
            </div>

            {/* 自定义端口 */}
            {state.scanMode === 'custom' && (
              <div style={{ marginBottom: 12 }}>
                <Input
                  value={state.customPorts}
                  onChange={e => updateField('customPorts', e.target.value)}
                  placeholder="80,443,8080 或 1-1000"
                  size="small"
                  className="misc-plain-input"
                />
              </div>
            )}

            {/* 高级配置 */}
            <div style={{ marginBottom: 12 }}>
              <Row gutter={8}>
                <Col span={12}>
                  <Text type="secondary" style={{ fontSize: 11 }}>并发数</Text>
                  <Input
                    value={state.threads}
                    onChange={e => {
                      const val = e.target.value;
                      if (val === '') {
                        updateField('threads', '' as any);
                      } else {
                        const num = parseInt(val);
                        if (!isNaN(num)) updateField('threads', num);
                      }
                    }}
                    onBlur={e => {
                      const val = parseInt(e.target.value);
                      if (isNaN(val) || val <= 0) updateField('threads', 300);
                    }}
                    size="small"
                    style={{ width: '100%' }}
                    className="misc-plain-input"
                  />
                </Col>
                <Col span={12}>
                  <Text type="secondary" style={{ fontSize: 11 }}>超时(ms)</Text>
                  <Input
                    value={state.timeout}
                    onChange={e => {
                      const val = e.target.value;
                      if (val === '') {
                        updateField('timeout', '' as any);
                      } else {
                        const num = parseInt(val);
                        if (!isNaN(num)) updateField('timeout', num);
                      }
                    }}
                    onBlur={e => {
                      const val = parseInt(e.target.value);
                      if (isNaN(val) || val <= 0) updateField('timeout', 2000);
                    }}
                    size="small"
                    style={{ width: '100%' }}
                    className="misc-plain-input"
                  />
                </Col>
              </Row>
            </div>

            <div className="port-scan-hint" style={{ marginBottom: 12, padding: 6, borderRadius: 4 }}>
              <Text style={{ fontSize: 11 }}>
                🔬 默认启用指纹识别
              </Text>
            </div>

          </Card>
      }
    >
      <div className="tool-pane-stack misc-tool-result-stack" style={{ flex: 1, minHeight: 0 }}>
          <div className="misc-primary-toolbar port-scan-primary-toolbar">
            <div className="misc-primary-target">
              <Text style={{ display: 'block', marginBottom: 4, fontSize: 12 }}>
                <AimOutlined /> 扫描目标 · {targetCount}
              </Text>
              <TextArea
                value={state.targets}
                onChange={e => updateField('targets', e.target.value)}
                placeholder="支持IP、域名、CIDR网段，每行一个"
                rows={2}
                className="misc-plain-textarea compact"
                style={{ fontSize: 12 }}
              />
            </div>
            <div className="misc-primary-actions">
              <Button
                onClick={handleScan}
                disabled={scanning}
                className="misc-action-button misc-action-button-primary misc-fileleak-button"
              >
                {scanning ? '扫描中...' : '开始扫描'}
              </Button>
              {scanning && (
                <Button
                  onClick={handleStopScan}
                  size="small"
                  className="misc-action-button misc-action-button-danger misc-fileleak-button"
                >
                  停止扫描
                </Button>
              )}
              <Button
                size="small"
                onClick={() => updateField('targets', '')}
                disabled={scanning || !state.targets.trim()}
                className="misc-action-button misc-fileleak-button"
              >
                清空目标
              </Button>
              <MiscConfigButton />
              <span className="misc-primary-hint">{state.scanMode} · {getCurrentPortCount()} 端口</span>
            </div>
          </div>
          {/* 扫描状态栏 */}
          {(scanning || progress.status === 'completed' || progress.status === 'stopped') && (
            <div className="port-scan-status-bar" style={{ 
              marginBottom: 8, 
              padding: '6px 12px', 
              borderRadius: 6,
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              flexWrap: 'wrap',
              flexShrink: 0,
              gap: 12
            }}>
              <Space size="large">
                {progress.status === 'scanning' && <Tag icon={<SyncOutlined spin />} color="processing">扫描中</Tag>}
                {progress.status === 'completed' && <Tag icon={<CheckCircleOutlined />} color="success">完成</Tag>}
                {progress.status === 'stopped' && <Tag icon={<StopOutlined />} color="warning">已停止</Tag>}
                <Text>
                  <GlobalOutlined style={{ marginRight: 4 }} />
                  {progress.totalCount > 0 
                    ? `${Math.round(progress.scannedCount / progress.totalCount * 100)}% (${progress.scannedCount}/${progress.totalCount} 端口)` 
                    : '准备中...'}
                </Text>
                <Text style={{ color: 'var(--success)' }}>
                  <CheckCircleOutlined style={{ marginRight: 4 }} />{results.length} 开放
                </Text>
                <Text style={{ color: 'var(--warning)' }}>
                  <ClockCircleOutlined style={{ marginRight: 4 }} />{elapsed || '0秒'}
                </Text>
              </Space>
            </div>
          )}




          {/* 服务统计 */}
          {state.stats && state.stats.service_stats && Object.keys(state.stats.service_stats).length > 0 && (
            <Card 
              title={<><DatabaseOutlined /> 服务分布</>}
              className="port-scan-card"
              style={{ marginBottom: 8, flexShrink: 0 }}
              styles={{ header: { borderColor: '#303030', color: '#fff', padding: '6px 12px' } }}
              size="small"
            >
              <Space wrap size={[4, 4]}>
                {Object.entries(state.stats.service_stats).map(([service, count]) => (
                  <Tag 
                    key={service} 
                    color={getServiceColor(service)}
                    style={{ fontSize: 12, padding: '2px 8px', margin: 0 }}
                  >
                    {service}: {count as number}
                  </Tag>
                ))}
              </Space>
            </Card>
          )}

          {/* 结果表格 */}
          <Card 
            title={
              <Space size="small">
                <SafetyOutlined />
                扫描结果
                {results.length > 0 && (
                  <Tag color="blue">
                    {scanning && <SyncOutlined spin style={{ marginRight: 4 }} />}
                    {results.length}
                  </Tag>
                )}
              </Space>
            }
            extra={
              results.length > 0 && (
                <Space size="small">
                  <Button onClick={copyResults} size="small" className="misc-action-button misc-fileleak-button">复制</Button>
                  <Button onClick={exportResults} size="small" className="misc-action-button misc-action-button-primary misc-fileleak-button">导出</Button>
                </Space>
              )
            }
            size="small"
            className="port-scan-card"
            style={{ 
              flex: 1,
              display: 'flex',
              flexDirection: 'column',
              overflow: 'hidden'
            }}
            styles={{ 
              header: { padding: '6px 12px', flexShrink: 0 },
              body: { 
                flex: 1, 
                display: 'flex',
                flexDirection: 'column',
                overflow: 'hidden',
                padding: '8px'
              }
            }}
          >
            {results.length > 0 ? (
              <div style={{ flex: 1, display: 'flex', flexDirection: 'column', minHeight: 0, overflow: 'hidden' }}>
                {selectedRowKeys.length > 0 && (
                  <div style={{ marginBottom: 8, padding: '8px 12px', background: '#f0f2f5', borderRadius: 4, flexShrink: 0 }}>
                    <Space>
                      <Text>已选择 {selectedRowKeys.length} 项</Text>
                      {bruteLinkEnabled && (
                        <Button
                          size="small"
                          onClick={() => {
                            const selectedResults = results.filter(
                              r => selectedRowKeys.includes(`${r.ip}:${r.port}`)
                            );
                            sendToBruteForce(selectedResults);
                          }}
                          className="misc-action-button misc-action-button-primary misc-fileleak-button"
                        >
                          批量发送到密码爆破
                        </Button>
                      )}
                      <Button
                        size="small"
                        onClick={() => setSelectedRowKeys([])}
                        className="misc-action-button misc-fileleak-button"
                      >
                        取消选择
                      </Button>
                    </Space>
                  </div>
                )}
                <YokanVirtualTable
                  dataSource={results}
                  columns={columns}
                  rowKey={(record) => `${record.ip}:${record.port}`}
                  className="yokan-flex-table"
                  rowSelection={{
                    selectedRowKeys,
                    onChange: (keys) => setSelectedRowKeys(keys),
                    getCheckboxProps: () => ({
                      'data-audit-ignore': 'true',
                    } as any),
                    columnTitle: (originNode) => (
                      <span data-audit-ignore="true">{originNode}</span>
                    ),
                    renderCell: (_checked, _record, _index, originNode) => (
                      <span data-audit-ignore="true">{originNode}</span>
                    ),
                    selections: [
                      Table.SELECTION_ALL,
                      Table.SELECTION_INVERT,
                      Table.SELECTION_NONE,
                    ],
                  }}
                  pagination={{
                    defaultPageSize: 20,
                    showSizeChanger: false,
                    showQuickJumper: true,
                    showTotal: (total) => `共 ${total} 条`,
                  }}
                  size="small"
                  tableLayout="fixed"
                  style={{ background: 'transparent' }}
                  virtualThreshold={40}
                />
              </div>
            ) : (
              <Empty 
                description={
                  <Text type="secondary">
                    {scanning ? (
                      <Space>
                        <SyncOutlined spin />
                        扫描进行中，结果将实时显示...
                      </Space>
                    ) : '暂无扫描结果，请配置目标后开始扫描'}
                  </Text>
                }
                image={Empty.PRESENTED_IMAGE_SIMPLE}
              />
            )}
          </Card>
      </div>
    </MiscResultsWorkspace>
  );
}
