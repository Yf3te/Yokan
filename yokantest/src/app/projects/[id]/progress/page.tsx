'use client';

import React, { useState, useEffect, useCallback, useRef, useMemo } from 'react';
import {
  Button,
  Spin,
  App,
  Progress,
  Tag
} from 'antd';
import { 
  LoadingOutlined,
  ExclamationCircleOutlined,
  FileTextOutlined,
  PlayCircleOutlined,
  CodeOutlined,
  ReloadOutlined,
  PauseCircleOutlined
} from '@ant-design/icons';
import { useParams, useSearchParams, useRouter } from 'next/navigation';
import apiService from '../../../api/apiService';
import { parseAttackChainStructure, type AttackChainNode, type ParsedAttackChain } from '../../../../utils/attackChainParser';
import { formatResultData, formatInputData } from '../../../../utils/formatUtils';
import { indexedDBManager } from '../../../../utils/indexedDB';
import { useTaskManager, TaskStatus } from '@/contexts/TaskManagerContext';
import { AppPageShell } from '@/components/layout/AppPageShell';
import {
  evaluateProgressIncrementalSync,
  extractProgressIncrementalUpdates,
  formatProgressPercent,
  getProgressNodeCountSummary,
  getProgressNodeProgress,
  getProgressNodeStatusText,
  getProgressNodeStatus,
  hasMeaningfulNodeData,
  mergeProgressExecutionNodeRecord,
  mergeProgressExecutionState,
  pickPreferredProgressNodeId,
  preferProgressExecutionSnapshot,
  PROGRESS_TERMINAL_BLOCK_CLASS_NAMES,
  resolveExecutionNodeByChainNode,
  reduceProgressExecutionIncrementalUpdates,
  shouldShowProgressNodeWaitNote,
} from './progressPageUtils';

// 定义接口
interface ToolNode {
  id: string;
  name: string;
  type: string;
  parent_id?: string;
  children?: string[];
  config?: any;
  status?: 'pending' | 'running' | 'completed' | 'failed';
  progress?: number;
  progress_detail?: {
    completed?: number;
    total?: number;
    message?: string;
  };
  output_data?: any;
  input_data?: any;
  error?: any;
}

interface AttackChain {
  id: string;
  name: string;
  description: string;
  tool_nodes: ToolNode[];
  steps?: any[];
}

interface AttackChainExecution {
  id: string;
  chain_id?: number;
  status: string;
  progress: number;
  current_step?: number | string;
  attack_chain?: AttackChain;
  nodes?: ToolNode[];
  node_results?: any;
  targets?: string[];
  results?: any[];
}

interface RuntimeLogEntry {
  type?: string;
  level?: string;
  stage?: string;
  message: string;
  target?: string;
  timestamp?: number;
}

const PROJECT_RUNTIME_EVENT_LIMIT = 120;
const PROJECT_RUNTIME_RENDER_LIMIT = 14;

function normalizeProjectRuntimeEvent(raw: unknown): RuntimeLogEntry | null {
  let event = raw;
  if (typeof event === 'string') {
    const rawMessage = event;
    try {
      event = JSON.parse(rawMessage);
    } catch {
      const message = rawMessage.trim();
      return message ? { message, timestamp: Date.now() } : null;
    }
  }
  if (!event || typeof event !== 'object') return null;
  const value = event as Record<string, unknown>;
  const message = String(value.message || value.stage || value.type || '').trim();
  if (!message) return null;
  const data = value.data && typeof value.data === 'object' ? value.data as Record<string, unknown> : undefined;
  return {
    type: typeof value.type === 'string' ? value.type : undefined,
    level: typeof value.level === 'string' ? value.level : undefined,
    stage: typeof value.stage === 'string' ? value.stage : undefined,
    message,
    target: typeof value.target === 'string'
      ? value.target
      : (data && typeof data.target === 'string' ? data.target : undefined),
    timestamp: typeof value.timestamp === 'number' ? value.timestamp : Date.now(),
  };
}

function formatRuntimeLogTime(timestamp?: number) {
  if (!timestamp) return '--:--:--';
  return new Date(timestamp).toLocaleTimeString('zh-CN', {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  });
}

function tryParseJSONValue<T = any>(value: unknown): T | null {
  if (!value) {
    return null;
  }
  if (typeof value === 'object') {
    return value as T;
  }
  if (typeof value !== 'string') {
    return null;
  }
  try {
    return JSON.parse(value) as T;
  } catch {
    return null;
  }
}

function normalizeExecutionNodesPayload(executionData: any): ToolNode[] | undefined {
  if (Array.isArray(executionData?.nodes)) {
    return executionData.nodes;
  }
  if (Array.isArray(executionData?.Nodes)) {
    return executionData.Nodes;
  }

  const snapshotCandidates = [
    executionData?.nodes_snapshot,
    executionData?.NodesSnapshot,
    executionData?.results,
  ];

  for (const candidate of snapshotCandidates) {
    const parsed = tryParseJSONValue<any>(candidate);
    if (!parsed) continue;
    if (Array.isArray(parsed)) return parsed as ToolNode[];
    if (Array.isArray(parsed.nodes)) return parsed.nodes as ToolNode[];
  }

  return undefined;
}

function normalizeExecutionNodeResultsPayload(executionData: any): Record<string, any> | undefined {
  if (executionData?.node_results && typeof executionData.node_results === 'object') {
    return executionData.node_results;
  }

  const parsedResults = tryParseJSONValue<any>(executionData?.results);
  if (parsedResults?.node_results && typeof parsedResults.node_results === 'object') {
    return parsedResults.node_results;
  }

  return undefined;
}

function normalizeNodeOutputPayload(outputData: unknown): unknown {
  if (!Array.isArray(outputData)) {
    return outputData;
  }

  if (outputData.length === 1) {
    const [firstItem] = outputData;
    if (
      firstItem &&
      typeof firstItem === 'object' &&
      !Array.isArray(firstItem) &&
      Array.isArray((firstItem as any).data)
    ) {
      return (firstItem as any).data;
    }
  }

  return outputData;
}

function choosePreferredNodePayload(primary: unknown, fallback: unknown): unknown {
  const normalizedPrimary = normalizeNodeOutputPayload(primary);
  const normalizedFallback = normalizeNodeOutputPayload(fallback);

  if (hasVisibleOutputData(normalizedPrimary)) {
    return normalizedPrimary;
  }
  return normalizedFallback;
}

function hasVisibleOutputData(outputData: unknown, nodeName?: string): boolean {
  if (Array.isArray(outputData)) {
    const normalizedItems = outputData.filter(Boolean);
    if (String(nodeName || '').includes('子域名')) {
      return normalizedItems.some((item) =>
        (typeof item?.subdomain === 'string' && item.subdomain.trim() !== '') ||
        (Array.isArray(item?.subdomains) && item.subdomains.some((sub: unknown) => typeof sub === 'string' && sub.trim() !== ''))
      );
    }
    return normalizedItems.some((item) => item?.type !== 'progress_message');
  }
  return outputData !== null && outputData !== undefined && outputData !== '';
}

function extractPreferredOutputLine(item: any): string {
  if (!item) return '';
  if (typeof item === 'string') return item;
  if (typeof item !== 'object') return String(item);

  const isSmartTargetItem =
    String(item.source || '').includes('智能目标处理器') ||
    String(item.tool || '').includes('智能目标处理器') ||
    String(item.node_name || '').includes('智能目标处理器');
  if (isSmartTargetItem) {
    if (typeof item.output === 'string' && item.output.trim() !== '') {
      return item.output;
    }
    const typeLabel = ({
      ip: 'IP地址',
      domain: '主域名',
      url: 'URL',
      organization: '组织机构名',
    } as Record<string, string>)[String(item.type || '').toLowerCase()];
    if (typeof item.value === 'string' && item.value.trim() !== '' && typeLabel) {
      return `${item.value} [${typeLabel}]`;
    }
  }

  if (item.type === 'subdomain_result') {
    if (typeof item.subdomain === 'string' && item.subdomain.trim() !== '') {
      return item.subdomain;
    }
    return '';
  }
  if (typeof item.subdomain === 'string' && item.subdomain.trim() !== '') {
    return item.subdomain;
  }
  if (item.type === 'dns_result') {
    const ip = item?.result?.main_ip || item?.result?.ip || item?.main_ip || item?.ip;
    if (typeof ip === 'string' && ip.trim() !== '') {
      return `${item.domain || item.target || ''} ${ip}`.trim();
    }
    return typeof item.domain === 'string' ? item.domain : '';
  }
  if (item.type === 'icp_result') return item.domain || item.target || '';
  if (item.type === 'target_result') return item.output || item.value || '';
  if (item.type === 'url_result') return item.url || item.value || '';
  if (item.type === 'url_alive_result') return item.url || '';
  if (item.type === 'fingerprint_result') {
    if (Array.isArray(item.fingerprints) && item.fingerprints.length > 0) {
      return `${item.url || item.value || ''} ${item.fingerprints.join(', ')}`.trim();
    }
    return item.url || '';
  }
  if (item.type === 'file_leak_result') return item.full_url || item.file_path || item.value || '';
  if (item.type === 'vulnerability_result') return [item.host, item.template_name || item.name || item.template_id].filter(Boolean).join(' ');
  if (item.type === 'subsidiary_result') return item.name || item.company || item.value || '';
  if (item.type === 'progress_message') return item.output || '';
  if (typeof item.url === 'string' && item.url.trim() !== '') return item.url;
  if (typeof item.value === 'string' && item.value.trim() !== '') return item.value;
  if (typeof item.output === 'string' && item.output.trim() !== '') return item.output;
  return formatResultData(item);
}

function formatProgressNodeOutput(outputData: any, nodeName?: string): string {
  if (Array.isArray(outputData)) {
    const normalizedItems = outputData.filter(Boolean);
    const itemsToRender = normalizedItems.filter((item) => item?.type !== 'progress_message');

    if (String(nodeName || '').includes('子域名')) {
      const rendered: string[] = [];
      for (const item of itemsToRender) {
        if (Array.isArray(item?.subdomains)) {
          for (const sub of item.subdomains) {
            if (typeof sub === 'string' && sub.trim()) {
              rendered.push(sub);
            }
          }
          continue;
        }
        const line = extractPreferredOutputLine(item);
        if (line.trim()) rendered.push(line);
      }
      return Array.from(new Set(rendered)).join('\n');
    }

    const rendered = itemsToRender
      .map((item) => extractPreferredOutputLine(item))
      .filter((line) => typeof line === 'string' && line.trim() !== '');
    return rendered.join('\n');
  }
  return formatResultData(outputData);
}

function joinClassNames(...values: Array<string | false | undefined>) {
  return values.filter(Boolean).join(' ');
}

function isActiveExecutionStatus(status?: string) {
  const normalized = String(status || '').toLowerCase();
  return normalized === 'pending' ||
    normalized === 'queued' ||
    normalized === 'running' ||
    normalized === 'stopping' ||
    normalized === 'force_stopping';
}

function getExecutionStatusLabel(status?: string) {
  switch (String(status || '').toLowerCase()) {
    case 'completed':
      return '已完成';
    case 'failed':
      return '失败';
    case 'interrupted':
      return '已中断';
    case 'stopped':
      return '已停止';
    case 'stopping':
      return '正在停止';
    case 'force_stopping':
      return '正在强制停止';
    case 'pending':
      return '排队中';
    case 'queued':
      return '待执行';
    case 'running':
      return '运行中';
    default:
      return '待命';
  }
}

function getExecutionStatusColor(status?: string) {
  switch (String(status || '').toLowerCase()) {
    case 'completed':
      return 'success';
    case 'failed':
    case 'interrupted':
      return 'error';
    case 'stopped':
      return 'warning';
    case 'pending':
    case 'queued':
    case 'running':
    case 'stopping':
    case 'force_stopping':
      return 'processing';
    default:
      return 'default';
  }
}

function getNodeStatusLabel(status?: string) {
  switch (String(status || '').toLowerCase()) {
    case 'completed':
      return '完成';
    case 'running':
      return '执行中';
    case 'failed':
      return '失败';
    default:
      return '待执行';
  }
}

export default function ProjectProgressPage() {
  const params = useParams();
  const searchParams = useSearchParams();
  const router = useRouter();
  const { message, modal } = App.useApp();
  const { addTask, updateTask } = useTaskManager();
  const taskManagerIdRef = useRef<string | null>(null);
  const projectId = params?.id;
  const executionId = searchParams?.get('executionId');
  const currentExecutionId =
    typeof window !== 'undefined'
      ? new URLSearchParams(window.location.search).get('executionId') || executionId
      : executionId;
  
  // 状态管理
  const [attackChainExecution, setAttackChainExecution] = useState<AttackChainExecution | null>(null);
  const [attackChain, setAttackChain] = useState<AttackChain | null>(null);
  const [loading, setLoading] = useState(false);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [userHasSelected, setUserHasSelected] = useState(false);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [isInitialized, setIsInitialized] = useState(false);
  const [executionNotFound, setExecutionNotFound] = useState(false); // 标记执行记录不存在
  const lastSinceRef = useRef<number>(0); // 🔥 增量更新时间戳
  const runtimeEventOffsetRef = useRef(0);
  const runtimeFetchInFlightRef = useRef(false);
  const emptyIncrementalPollsRef = useRef(0);
  const lastFullResyncAtRef = useRef(0);
  const [runtimeLogs, setRuntimeLogs] = useState<RuntimeLogEntry[]>([]);
  
  // 🔥 P0-2: 失败退避机制
  const [retryCount, setRetryCount] = useState(0);
  const [retryDelay, setRetryDelay] = useState(3000); // 初始3秒

  // 存储解析后的攻击链结构
  const [parsedChain, setParsedChain] = useState<ParsedAttackChain | null>(null);

  // 获取最新执行ID
  const getLatestExecutionId = useCallback(async () => {
    if (!projectId) return null;
    try {
      const projectIdStr = Array.isArray(projectId) ? projectId[0] : projectId;
      const response = await apiService.executions.getByProject(projectIdStr, { page: 1, size: 1, order: 'desc' });

      if (response && response.data && Array.isArray(response.data)) {
        const latestExecution = response.data[0];
        if (latestExecution && latestExecution.id) {
          return latestExecution.id;
        }
      }
    } catch (error) {
      console.error('获取执行列表失败:', error);
    }
    return null;
  }, [projectId]);

  // 获取选中节点的数据
  const selectedNodeData = useMemo(() => {
    if (!selectedNodeId) {
      return null;
    }
    
    // 先从 execution.nodes 中查找，必要时按攻击链节点名称回退
    let nodeFromExecution = resolveExecutionNodeByChainNode(
      selectedNodeId,
      attackChain?.tool_nodes,
      attackChainExecution?.nodes,
    );
    
    // 特殊处理：如果找到的节点没有有效输出，尝试查找同名的其他节点
    const normalizedNodeOutput = normalizeNodeOutputPayload(nodeFromExecution?.output_data);
    if (nodeFromExecution && (!normalizedNodeOutput || 
        (Array.isArray(normalizedNodeOutput) && normalizedNodeOutput.length === 0))) {
      const toolName = nodeFromExecution.name;
      const currentExecutionNodeId = nodeFromExecution.id;
      const alternativeNode = attackChainExecution?.nodes?.find(node => 
        node.name === toolName && 
        node.id !== currentExecutionNodeId && 
        hasMeaningfulNodeData(node)
      );
      
      if (alternativeNode) {
        nodeFromExecution = alternativeNode;
      }
    }
    
    const resultData = attackChainExecution?.node_results?.[selectedNodeId];

    if (nodeFromExecution && resultData) {
      return {
        ...nodeFromExecution,
        status: (resultData.success === true
          ? 'completed'
          : resultData.error
            ? 'failed'
            : nodeFromExecution.status) as ToolNode['status'],
        progress: Math.max(
          Number(nodeFromExecution.progress || 0),
          Number(resultData.success === true ? 100 : (resultData.progress || 0)),
        ),
        input_data: resultData.input_data || nodeFromExecution.input_data,
        output_data: choosePreferredNodePayload(
          resultData.data || resultData.output_data,
          nodeFromExecution.output_data,
        ),
        progress_detail: resultData.progress_detail || nodeFromExecution.progress_detail,
        error: resultData.error || nodeFromExecution.error,
      };
    }

    if (nodeFromExecution) {
      return {
        ...nodeFromExecution,
        output_data: normalizeNodeOutputPayload(nodeFromExecution.output_data),
      };
    }
    
    // 如果没找到，从node_results中查找
    if (resultData) {
      return {
        id: selectedNodeId,
        name: attackChain?.tool_nodes?.find(n => n.id === selectedNodeId)?.name || '未知工具',
        type: 'tool',
        status: (resultData.success === true ? 'completed' : (resultData.error ? 'failed' : 'running')) as ToolNode['status'],
        progress: resultData.success === true ? 100 : Number(resultData.progress || 0),
        output_data: choosePreferredNodePayload(resultData.data || resultData.output_data, resultData),
        input_data: resultData.input_data || null,
        progress_detail: resultData.progress_detail,
        error: resultData.error,
      };
    }
    
    return null;
  }, [selectedNodeId, attackChainExecution, attackChain]);

  // 加载攻击链数据
  const loadAttackChains = useCallback(async () => {
    try {
      console.log('开始加载攻击链...');
      const response = await apiService.attackChains.getAll();
      
      if (response && response.success && response.data) {
        const chains = response.data.items || [];
        
        if (chains.length > 0) {
          const formattedChains: AttackChain[] = chains.map((chain: any) => {
            const toolNodes = chain.tool_nodes?.map((node: any, index: number) => ({
              id: node.id?.toString() || `node_${index}`,
              name: node.name || node.Name || `节点${index + 1}`,
              type: node.type || node.Type || 'unknown',
              config: node.config || node.Config || {},
              parent_id: node.parent_id || node.ParentID || node.parentId || '',
              children: node.children || node.Children || []
            })) || [];
            
            return {
              id: chain.ID?.toString() || chain.id?.toString() || '',
              name: chain.Name || chain.name || '未命名攻击链',
              description: chain.Description || chain.description || '',
              tool_nodes: toolNodes,
              steps: chain.steps || []
            };
          });
          
          // 如果有executionId，尝试匹配对应的攻击链
          let chainMatched = false;
          if (executionId && formattedChains.length > 0) {
            const matches = executionId.match(/exec_(\d+)_/);
            if (matches && matches[1]) {
              const chainId = matches[1];
              const matchedChain = formattedChains.find(c => {
                const chainIdStr = String(chainId);
                const cIdStr = String(c.id);
                return cIdStr === chainIdStr;
              });
              
              if (matchedChain) {
                chainMatched = true;
                setAttackChain(matchedChain);
              }
            }
          }
          
          // 如果没有匹配到，使用第一个攻击链
          if (!chainMatched && formattedChains.length > 0) {
            const firstChain = formattedChains[0];
            setAttackChain(firstChain);
          }
        }
        setIsInitialized(true);
      }
    } catch (error) {
      console.error('加载攻击链失败:', error);
      setIsInitialized(true);
    }
  }, [executionId]);

  // 🔥 CACHE-P0-1: 从IndexedDB加载缓存数据
  const loadFromCache = useCallback(async (targetExecutionId: string) => {
    if (!projectId) return null;
    
    try {
      const projectIdStr = Array.isArray(projectId) ? projectId[0] : projectId;
      const cachedContext = await indexedDBManager.loadExecutionContext(projectIdStr, targetExecutionId);
      
      if (cachedContext) {
        console.log('✅ [IndexedDB] 从缓存加载执行上下文:', targetExecutionId);
        return cachedContext;
      }
    } catch (error) {
      console.error('❌ [IndexedDB] 加载缓存失败:', error);
    }
    
    return null;
  }, [projectId]);

  // 🔥 CACHE-P0-1: 保存数据到IndexedDB
  const saveToCache = useCallback(async (targetExecutionId: string, data: AttackChainExecution) => {
    if (!projectId) return;
    
    try {
      const projectIdStr = Array.isArray(projectId) ? projectId[0] : projectId;
      await indexedDBManager.saveExecutionContext(projectIdStr, targetExecutionId, data);
      console.log('✅ [IndexedDB] 执行上下文已缓存:', targetExecutionId);
    } catch (error) {
      console.error('❌ [IndexedDB] 保存缓存失败:', error);
    }
  }, [projectId]);

  // 加载攻击链执行数据（带缓存优先策略）
  const loadAttackChainExecution = useCallback(async (customExecutionId?: string) => {
    const targetExecutionId = customExecutionId || executionId;
    if (!targetExecutionId || !isInitialized || !projectId) {
      return;
    }
    const projectIdStr = Array.isArray(projectId) ? projectId[0] : projectId;
    if (targetExecutionId !== currentExecutionId) {
      runtimeEventOffsetRef.current = 0;
      setRuntimeLogs([]);
    }
    // 🔥 CACHE-P0-1: 执行快照只从 IndexedDB 恢复，不再使用 localStorage 存储大对象
    const cachedData = await loadFromCache(targetExecutionId);
    if (cachedData) {
      const preferredCachedSnapshot = preferProgressExecutionSnapshot(
        attackChainExecution,
        cachedData,
      ) as AttackChainExecution | null;
      if (preferredCachedSnapshot) {
        setAttackChainExecution(preferredCachedSnapshot);
        if (preferredCachedSnapshot.attack_chain) {
          setAttackChain(preferredCachedSnapshot.attack_chain);
        }
      }
      setLoading(false);
      console.log('⚡ [IndexedDB] 使用缓存数据，页面秒开');
    } else {
      // 缓存未命中，显示加载状态
      if (!attackChainExecution) {
        setLoading(true);
      }
    }

    try {
      const response = await apiService.executions.getByProjectAndId(projectIdStr, targetExecutionId);
      
      // 如果成功获取到数据，重置不存在标记
      setExecutionNotFound(false);
      
      let executionData = null;
      if (response && response.data) {
        executionData = response.data;
      } else if (response) {
        executionData = response;
      }
      
      if (executionData) {
        const normalizedNodes = normalizeExecutionNodesPayload(executionData);
        const normalizedNodeResults = normalizeExecutionNodeResultsPayload(executionData);
        const normalizedData: AttackChainExecution = {
          id: executionData.id || targetExecutionId,
          chain_id: executionData.chain_id,
          status: executionData.status || 'running',
          progress: executionData.progress || 0,
          current_step: executionData.current_step,
          attack_chain: executionData.attack_chain,
          nodes: normalizedNodes?.map((node) => ({
            ...node,
            output_data: normalizeNodeOutputPayload(node.output_data),
          })),
          node_results: normalizedNodeResults,
          targets: executionData.targets,
          results: executionData.results
        };
        const preferredSnapshot = preferProgressExecutionSnapshot(
          attackChainExecution || cachedData,
          normalizedData,
        ) as AttackChainExecution | null;

        if (preferredSnapshot) {
          setAttackChainExecution(preferredSnapshot);

          if (preferredSnapshot.attack_chain) {
            setAttackChain(preferredSnapshot.attack_chain);
          }

          // 🔥 CACHE-P0-1: 保存最新数据到IndexedDB
          saveToCache(targetExecutionId, preferredSnapshot);
        }
      }
    } catch (error: any) {
      console.error('❌ 加载攻击链执行状态失败:', error);
      
      // 处理404错误
      if (error.response && error.response.status === 404) {
        console.log('❌ [进度查询] 执行记录不存在:', targetExecutionId);
        setExecutionNotFound(true);
        setAutoRefresh(false);
        
        // 清除URL中的executionId参数
        const url = new URL(window.location.href);
        url.searchParams.delete('executionId');
        window.history.replaceState({}, '', url.pathname + url.search);
        
        message.error(`执行记录不存在 (${targetExecutionId})，请从攻击链页面重新启动任务`);
        return;
      }
      
      // 🔥 CACHE-P0-1: API失败但有缓存时，不显示错误
      if (!cachedData && !attackChainExecution) {
        message.error('加载攻击链执行状态失败');
      } else if (cachedData) {
        console.log('⚠️ [IndexedDB] API失败，但已使用缓存数据');
      }
    } finally {
      setLoading(false);
    }
  }, [attackChainExecution, currentExecutionId, executionId, isInitialized, loadFromCache, message, projectId, saveToCache]);

  useEffect(() => {
    if (!currentExecutionId || !attackChainExecution || !projectId) {
      return;
    }
    void saveToCache(currentExecutionId, attackChainExecution);
  }, [attackChainExecution, currentExecutionId, projectId, saveToCache]);

  const requestStopExecution = useCallback((targetExecutionId: string, force: boolean) => {
    if (!targetExecutionId) {
      return;
    }

    modal.confirm({
      title: force ? '确认强制停止执行' : '确认停止执行',
      content: force
        ? '强制停止会立即终止仍未退出的执行进程。'
        : '将先请求任务优雅停止；等待期间仍会持续刷新执行状态。',
      okText: force ? '强制停止' : '停止',
      cancelText: '取消',
      okButtonProps: { danger: true },
      onOk: async () => {
        try {
          const response = force
            ? await apiService.executions.forceStop(targetExecutionId)
            : await apiService.executions.stop(targetExecutionId);
          const envelope = response?.data || response;
          const result = envelope?.data || envelope;
          const expectedStatus = force ? 'force_stopping' : 'stopping';
          if (envelope?.success === false || result?.status !== expectedStatus) {
            message.error(envelope?.message || result?.message || `${force ? '强制停止' : '停止'}执行失败`);
            return;
          }

          setAttackChainExecution((previous) => previous
            ? { ...previous, status: expectedStatus }
            : previous);
          setAutoRefresh(true);
          message.success(force ? '已请求强制停止，正在等待任务退出' : '已请求停止，正在等待任务退出');
        } catch (error: any) {
          console.error(`${force ? '强制停止' : '停止'}执行失败:`, error);
          message.error(error?.response?.data?.message || error?.message || `${force ? '强制停止' : '停止'}执行失败`);
        }
      },
    });
  }, [message, modal]);

  const applyIncrementalUpdatesToExecution = useCallback((updates: any[]) => {
    if (!updates.length) {
      return false;
    }

    setAttackChainExecution(prev => {
      if (!prev) return prev;

      const updated = { ...prev };
      const updatedNodes = [...(prev.nodes || [])];
      const updatedNodeResults = { ...(prev.node_results || {}) };

      for (const update of updates) {
        const { data_type, payload } = update;
        const locateNodeIndex = () =>
          updatedNodes.findIndex(
            (node) => node.id === payload.node_id || (payload.name && node.name === payload.name)
          );

        switch (data_type) {
          case 'node_status':
            if (payload.node_id || payload.name) {
              const nodeIndex = locateNodeIndex();
              const nodePatch: Partial<ToolNode> = {
                id: payload.node_id || payload.name,
                name: payload.name,
                status: payload.status as ToolNode['status'],
                progress: Number(payload.progress || 0),
                progress_detail: payload.progress_detail,
                input_data: payload.input_data,
                output_data: normalizeNodeOutputPayload(payload.output_data),
                error: payload.error,
              };
              if (nodeIndex >= 0) {
                updatedNodes[nodeIndex] = mergeProgressExecutionNodeRecord(updatedNodes[nodeIndex], nodePatch);
              } else {
                updatedNodes.push(
                  mergeProgressExecutionNodeRecord(
                    {
                      id: payload.node_id || payload.name,
                      name: payload.name,
                      type: 'tool',
                      status: 'pending',
                      progress: 0,
                    },
                    nodePatch,
                  )
                );
              }
            }
            break;

          case 'node_result':
            if (payload.node_id || payload.name) {
              const existingNodeResult = updatedNodeResults[payload.node_id] || {};
              const nextNodeStatus = payload.success ? 'completed' : (payload.error ? 'failed' : 'running');
              updatedNodeResults[payload.node_id] = {
                ...existingNodeResult,
                ...payload,
                progress: Math.max(existingNodeResult.progress || 0, payload.progress || 0),
                success: existingNodeResult.success === true ? true : payload.success,
                error: existingNodeResult.error || payload.error,
              };

              const nodeIndex = locateNodeIndex();
              const nodePatch: Partial<ToolNode> = {
                id: payload.node_id || payload.name,
                name: payload.name,
                status: nextNodeStatus as ToolNode['status'],
                progress: payload.success ? 100 : (payload.progress || 0),
                progress_detail: payload.progress_detail,
                output_data: choosePreferredNodePayload(payload.data, payload.output_data),
                input_data: payload.input_data,
                error: payload.error,
              };
              if (nodeIndex >= 0) {
                updatedNodes[nodeIndex] = mergeProgressExecutionNodeRecord(updatedNodes[nodeIndex], nodePatch);
              } else {
                updatedNodes.push(
                  mergeProgressExecutionNodeRecord(
                    {
                      id: payload.node_id || payload.name,
                      name: payload.name,
                      type: 'tool',
                      status: 'pending',
                      progress: 0,
                    },
                    nodePatch,
                  )
                );
              }
            }
            break;

          case 'node_partial_result':
            if (payload.node_id || payload.name) {
              const nodeIndex = locateNodeIndex();
              const partialItem = payload.item;
              if (nodeIndex >= 0) {
                const existingOutput = Array.isArray(updatedNodes[nodeIndex].output_data)
                  ? updatedNodes[nodeIndex].output_data
                  : updatedNodes[nodeIndex].output_data
                    ? [updatedNodes[nodeIndex].output_data]
                    : [];
                updatedNodes[nodeIndex] = {
                  ...updatedNodes[nodeIndex],
                  status: updatedNodes[nodeIndex].status === 'pending' ? 'running' : updatedNodes[nodeIndex].status,
                  output_data: partialItem ? [...existingOutput, partialItem].slice(-200) : existingOutput,
                };
              } else {
                updatedNodes.push({
                  id: payload.node_id || payload.name,
                  name: payload.name || payload.node_id,
                  type: 'tool',
                  status: 'running',
                  progress: 0,
                  output_data: partialItem ? [partialItem] : [],
                });
              }
            }
            break;

          case 'execution_status':
            Object.assign(
              updated,
              mergeProgressExecutionState(updated, {
                status: payload.status,
                progress: payload.progress,
                current_step: payload.current_step,
              })
            );
            if (taskManagerIdRef.current && payload.progress != null) {
              updateTask(taskManagerIdRef.current, {
                status: TaskStatus.RUNNING,
                progress: Math.round(payload.progress),
              });
            }
            break;

          case 'execution_complete':
            Object.assign(
              updated,
              mergeProgressExecutionState(updated, {
                status: 'completed',
                progress: 100,
              })
            );
            if (taskManagerIdRef.current) {
              updateTask(taskManagerIdRef.current, {
                status: TaskStatus.COMPLETED,
                progress: 100,
              });
            }
            break;

          case 'execution_stopped':
            Object.assign(updated, reduceProgressExecutionIncrementalUpdates(updated, [update]));
            if (taskManagerIdRef.current) {
              updateTask(taskManagerIdRef.current, {
                status: TaskStatus.CANCELLED,
                progress: updated.progress ?? 0,
              });
            }
            break;

          default:
            if (payload && typeof payload === 'object' && (payload.node_id || payload.node_name)) {
              const targetNodeId = payload.node_id || payload.node_name;
              const nodeIndex = updatedNodes.findIndex(
                (node) => node.id === targetNodeId || node.name === payload.node_name
              );
              const nextItem = { ...payload, type: data_type };
              if (nodeIndex >= 0) {
                const existingOutput = Array.isArray(updatedNodes[nodeIndex].output_data)
                  ? normalizeNodeOutputPayload(updatedNodes[nodeIndex].output_data) as any[]
                  : updatedNodes[nodeIndex].output_data
                    ? [updatedNodes[nodeIndex].output_data]
                    : [];
                updatedNodes[nodeIndex] = {
                  ...updatedNodes[nodeIndex],
                  output_data: [...existingOutput, nextItem].slice(-200),
                };
              }
            }
            break;
        }
      }

      updated.nodes = updatedNodes;
      updated.node_results = updatedNodeResults;

      return updated;
    });

    return true;
  }, [updateTask]);

  const fetchRuntimeEvents = useCallback(async (targetExecutionId: string) => {
    if (!targetExecutionId || runtimeFetchInFlightRef.current) {
      return;
    }
    runtimeFetchInFlightRef.current = true;
    const eventsSince = runtimeEventOffsetRef.current;
    try {
      let response = await apiService.asyncTask.getRuntime(targetExecutionId, {
        events_since: eventsSince,
        limit: 200,
      });
      let events = Array.isArray(response?.events)
        ? response.events.map(normalizeProjectRuntimeEvent).filter(Boolean) as RuntimeLogEntry[]
        : [];
      let eventTotal = Number(response?.event_total || 0);

      // 首次打开已运行很久或已结束的 execution 时直接补取尾部事件。
      // 否则只拿到最早的 200 条，页面会永久停在旧心跳，看不到最终失败/完成日志。
      if (eventsSince === 0 && eventTotal > PROJECT_RUNTIME_EVENT_LIMIT) {
        const tailOffset = Math.max(0, eventTotal - PROJECT_RUNTIME_EVENT_LIMIT);
        response = await apiService.asyncTask.getRuntime(targetExecutionId, {
          events_since: tailOffset,
          limit: PROJECT_RUNTIME_EVENT_LIMIT,
        });
        events = Array.isArray(response?.events)
          ? response.events.map(normalizeProjectRuntimeEvent).filter(Boolean) as RuntimeLogEntry[]
          : [];
        eventTotal = Number(response?.event_total || eventTotal);
        setRuntimeLogs(events.slice(-PROJECT_RUNTIME_EVENT_LIMIT));
        runtimeEventOffsetRef.current = Math.max(eventTotal, tailOffset + events.length);
        return;
      }

      if (events.length > 0) {
        setRuntimeLogs((prev) => [...prev, ...events].slice(-PROJECT_RUNTIME_EVENT_LIMIT));
        runtimeEventOffsetRef.current = Math.max(runtimeEventOffsetRef.current, eventsSince + events.length);
      } else if (eventTotal > runtimeEventOffsetRef.current) {
        runtimeEventOffsetRef.current = eventTotal;
      }
    } catch {
      // 运行日志是辅助视图，失败不打断项目进度轮询。
    } finally {
      runtimeFetchInFlightRef.current = false;
    }
  }, []);


  useEffect(() => {
    runtimeEventOffsetRef.current = 0;
    setRuntimeLogs([]);
    if (currentExecutionId) {
      void fetchRuntimeEvents(currentExecutionId);
    }
  }, [currentExecutionId, fetchRuntimeEvents]);

  // 🔥 增量更新函数 - 只获取变化的数据（带失败退避机制）
  const loadIncrementalUpdates = useCallback(async (targetExecutionId: string) => {
    if (!targetExecutionId || !isInitialized || !projectId) {
      return;
    }
    
    try {
      const response = await apiService.executions.getIncremental(targetExecutionId, lastSinceRef.current);
      void fetchRuntimeEvents(targetExecutionId);
      
      // 🔥 P0-2: 成功后重置重试计数
      setRetryCount(0);
      setRetryDelay(3000);
      
      if (response && response.success && response.data) {
        const updates = extractProgressIncrementalUpdates(response);
        const syncDecision = evaluateProgressIncrementalSync({
          executionStatus: attackChainExecution?.status,
          progress: attackChainExecution?.progress,
          updatesLength: updates.length,
          consecutiveEmptyPolls: emptyIncrementalPollsRef.current,
          lastSince: lastSinceRef.current,
          now: Date.now(),
          lastFullResyncAt: lastFullResyncAtRef.current,
        });
        emptyIncrementalPollsRef.current = syncDecision.nextConsecutiveEmptyPolls;

        if (syncDecision.shouldForceFullResync) {
          console.log('♻️ [进度查询] 连续空增量且状态卡住，触发 full resync');
          lastSinceRef.current = syncDecision.nextSince;
          lastFullResyncAtRef.current = syncDecision.nextLastFullResyncAt;

          const fullSyncResponse = await apiService.executions.getIncremental(targetExecutionId, 0);
          const fullSyncUpdates = extractProgressIncrementalUpdates(fullSyncResponse);

          if (fullSyncUpdates.length > 0) {
            const latestTimestamp = Math.max(...fullSyncUpdates.map((u: any) => u.timestamp || 0));
            if (latestTimestamp > lastSinceRef.current) {
              lastSinceRef.current = latestTimestamp;
            }
            emptyIncrementalPollsRef.current = 0;
            applyIncrementalUpdatesToExecution(fullSyncUpdates);
            return;
          }
        }
        
        if (updates.length > 0) {
          console.log(`📥 [增量更新] 收到 ${updates.length} 条更新`);
          
          // 更新时间戳
          const latestTimestamp = Math.max(...updates.map((u: any) => u.timestamp || 0));
          if (latestTimestamp > lastSinceRef.current) {
            lastSinceRef.current = latestTimestamp;
          }
          emptyIncrementalPollsRef.current = 0;
          applyIncrementalUpdatesToExecution(updates);
        }
      }
    } catch (error: any) {
      // 🔥 P0-2: 失败后指数退避
      if (error.response?.status === 404) {
        console.log('⚠️ [增量更新] 执行记录不存在，停止轮询');
        setExecutionNotFound(true);
        setAutoRefresh(false);
      } else {
        const newRetryCount = retryCount + 1;
        const newDelay = Math.min(retryDelay * 2, 16000); // 最大16秒
        
        setRetryCount(newRetryCount);
        setRetryDelay(newDelay);
        
        console.warn(`⚠️ [增量更新] 失败 (第${newRetryCount}次)，${newDelay/1000}秒后重试:`, error.message);
        
        // 超过5次失败，停止自动刷新
        if (newRetryCount >= 5) {
          setAutoRefresh(false);
          message.error('连接失败次数过多，已停止自动刷新。请检查网络连接或手动刷新。');
        }
      }
    }
  }, [applyIncrementalUpdatesToExecution, attackChainExecution?.progress, attackChainExecution?.status, fetchRuntimeEvents, isInitialized, message, projectId, retryCount, retryDelay]);

  // 获取节点状态
  const getNodeStatus = (nodeId: string): 'pending' | 'running' | 'completed' | 'failed' => {
    const orderedChainNodes = parsedChain?.executionFlow || attackChain?.tool_nodes;
    return getProgressNodeStatus(
      nodeId,
      orderedChainNodes,
      attackChainExecution?.nodes,
      attackChainExecution?.node_results,
      attackChainExecution,
    );
  };

  // 获取节点等待状态的显示文本 - 完全按照info-gathering页面的逻辑
  const getWaitingStatus = (node: AttackChainNode) => {
    const nodeStatus = getNodeStatus(node.id);
    const nodeCountSummary = getProgressNodeCountSummary(
      node.id,
      parsedChain?.executionFlow || attackChain?.tool_nodes,
      attackChainExecution?.nodes,
      attackChainExecution?.node_results,
    );
    const nodeProgress = getProgressNodeProgress(
      node.id,
      parsedChain?.executionFlow || attackChain?.tool_nodes,
      attackChainExecution?.nodes,
      attackChainExecution?.node_results,
      attackChainExecution,
    );
    if (nodeStatus !== 'pending' || nodeProgress > 0) {
      return getProgressNodeStatusText(node, nodeStatus, nodeProgress, nodeCountSummary);
    }

    if (!node.inputs || node.inputs.length === 0) {
      return '就绪'; // 起始节点
    }
    
    // 获取输入节点的名称
    const inputNodeNames = node.inputs.map(inputId => {
      const inputNode = parsedChain?.executionFlow.find(n => n.id === inputId);
      return inputNode?.name || inputId.slice(-4); // 显示名称或ID后4位
    });
    
    if (inputNodeNames.length === 1) {
      return `待完成${inputNodeNames[0]}`;
    } else if (inputNodeNames.length > 1) {
      return `待完成${inputNodeNames.join('+')}`;
    }
    
    return '配置中';
  };

  // 解析攻击链结构
  useEffect(() => {
    if (attackChain) {
      try {
        const parsed = parseAttackChainStructure(attackChain as any);
        setParsedChain(parsed);
      } catch (error) {
        console.error('解析攻击链结构失败:', error);
        setParsedChain(null);
      }
    }
  }, [attackChain]);

  useEffect(() => {
    if (userHasSelected) {
      return;
    }

    const preferredNodeId = pickPreferredProgressNodeId(
      parsedChain?.executionFlow || attackChain?.tool_nodes,
      attackChainExecution?.nodes,
      attackChainExecution?.node_results,
      attackChainExecution,
    );

    if (preferredNodeId && preferredNodeId !== selectedNodeId) {
      setSelectedNodeId(preferredNodeId);
    }
  }, [
    attackChain?.tool_nodes,
    attackChainExecution?.node_results,
    attackChainExecution?.nodes,
    parsedChain,
    selectedNodeId,
    userHasSelected,
  ]);

  // 渲染攻击链流程
  const renderUnifiedAttackChainFlow = () => {
    if (!attackChain?.tool_nodes || attackChain.tool_nodes.length === 0) {
      return <div className="tool-empty-state">暂无攻击链数据</div>;
    }

    if (!parsedChain) {
      return <div className="tool-empty-state">解析执行流程...</div>;
    }

    try {
      const renderNode = (node: AttackChainNode, size: 'small' | 'medium' = 'medium') => {
        const isSelected = selectedNodeId === node.id;
        const nodeStatus = getNodeStatus(node.id);
        const nodeCountSummary = getProgressNodeCountSummary(
          node.id,
          parsedChain?.executionFlow || attackChain?.tool_nodes,
          attackChainExecution?.nodes,
          attackChainExecution?.node_results,
        );
        const nodeProgress = getProgressNodeProgress(
          node.id,
          parsedChain?.executionFlow || attackChain?.tool_nodes,
          attackChainExecution?.nodes,
          attackChainExecution?.node_results,
          attackChainExecution,
        );
        const showNodeProgress = nodeStatus !== 'pending' || nodeProgress > 0;

        return (
          <button
            type="button"
            className={joinClassNames(
              'progress-node',
              size === 'small' && 'compact',
              `status-${nodeStatus}`,
              isSelected && 'selected',
              node.isSyncPoint && 'sync',
              node.isParallel && 'parallel',
            )}
            onClick={() => {
              setSelectedNodeId(node.id);
              setUserHasSelected(true);
            }}
          >
            {node.isSyncPoint && (
              <span className="progress-node-flag sync">同步</span>
            )}
            {node.isParallel && (
              <span className="progress-node-flag parallel">分支</span>
            )}

            <span className={joinClassNames('progress-node-dot', `status-${nodeStatus}`)} />
            <div className="progress-node-main">
              <div className="progress-node-title-row">
                <span className="progress-node-name">{node.name}</span>
                {showNodeProgress ? (
                  <span className={joinClassNames('progress-node-progress', `status-${nodeStatus}`)}>
                    <Progress
                      className={joinClassNames('progress-node-progress-bar', `status-${nodeStatus}`)}
                      percent={nodeProgress}
                      size="small"
                      showInfo={false}
                      strokeColor={
                        nodeStatus === 'completed'
                          ? '#22c55e'
                          : nodeStatus === 'failed'
                            ? '#ef4444'
                            : '#f59e0b'
                      }
                      trailColor="rgba(148, 163, 184, 0.16)"
                      strokeWidth={2}
                    />
                    <span className={joinClassNames('progress-node-progress-value', `status-${nodeStatus}`)}>{formatProgressPercent(nodeProgress)}%</span>
                  </span>
                ) : null}
              </div>

              <div className={joinClassNames('progress-node-wait', `status-${nodeStatus}`)}>
                {nodeCountSummary?.total
                  ? `${Math.min(nodeCountSummary.completed || 0, nodeCountSummary.total)}/${nodeCountSummary.total}`
                  : getWaitingStatus(node)}
              </div>

              {shouldShowProgressNodeWaitNote(node, nodeStatus) ? (
                <div className="progress-node-note">等待 {node.waitFor?.length || 0} 个前置节点</div>
              ) : null}
            </div>
          </button>
        );
      };

      return (
        <div className="progress-flow">
          {parsedChain.parallelGroups.map((group, groupIndex) => (
            <div key={`${groupIndex}-${group.map((node) => node.id).join('-')}`} className="progress-flow-layer">
              <div className="progress-flow-layer-label">
                <span className="progress-flow-layer-step">第 {groupIndex + 1} 层</span>
                <span className="progress-flow-layer-meta">{group.length > 1 ? `${group.length} 并行` : '串行'}</span>
              </div>
              <div className="progress-flow-layer-content">
                {group.length === 1 ? (
                  renderNode(group[0], 'medium')
                ) : (
                  <div className="progress-flow-branches">
                    {group.map((node, nodeIndex) => (
                      <div key={node.id} className="progress-flow-branch">
                        <div className="progress-flow-branch-label">分支 {nodeIndex + 1}</div>
                        {renderNode(node, 'small')}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          ))}
        </div>
      );
    } catch (error) {
      console.error('❌ 攻击链解析失败:', error);
      return <div className="tool-empty-state">执行流程解析失败</div>;
    }
  };

  // 初始化加载
  useEffect(() => {
    if (projectId && !isInitialized) {
      loadAttackChains();
    }
  }, [projectId, isInitialized, loadAttackChains]);

  // 获取最新执行ID或加载指定执行
  useEffect(() => {
    if (isInitialized && !attackChainExecution) {
      if (executionId) {
        loadAttackChainExecution();
      } else {
        getLatestExecutionId().then(latestId => {
          if (latestId) {
            window.history.replaceState({}, '', `/projects/${projectId}/progress?executionId=${latestId}`);
            loadAttackChainExecution(latestId);
          }
        });
      }
    }
  }, [executionId, isInitialized, attackChainExecution, getLatestExecutionId, loadAttackChainExecution, projectId]);

  // 🔥 自动刷新 - 使用增量更新API提高效率
  useEffect(() => {
    // 如果执行记录不存在，停止自动刷新
    if (executionNotFound) {
      console.log('🛑 [进度查询] 执行记录不存在，停止自动刷新');
      setAutoRefresh(false);
      return;
    }
    
    if (autoRefresh && isInitialized && attackChainExecution) {
      // 只有在攻击链执行中时才自动刷新
      const status = attackChainExecution.status;
      if (status === 'completed' || status === 'failed' || status === 'stopped' || status === 'interrupted') {
        console.log('🛑 [进度查询] 攻击链已完成/中断，停止自动刷新，状态:', status);
        setAutoRefresh(false);
        // 更新全局任务监控
        if (taskManagerIdRef.current) {
          updateTask(taskManagerIdRef.current, {
            status:
              status === 'completed'
                ? TaskStatus.COMPLETED
                : status === 'stopped'
                  ? TaskStatus.CANCELLED
                  : TaskStatus.FAILED,
            progress: attackChainExecution.progress ?? 100,
          });
        }
        return;
      }

      // 注册到全局任务监控（仅首次）
      if (!taskManagerIdRef.current) {
        taskManagerIdRef.current = addTask({
          name: `攻击链执行 #${attackChainExecution.id}`,
          type: 'attack-chain',
          metadata: { route: `/projects/${projectId}/progress?executionId=${currentExecutionId || executionId}` },
        });
      }
      
      console.log('🔄 [进度查询] 攻击链执行中，启动增量更新轮询，状态:', status);
      if (currentExecutionId) {
        void loadIncrementalUpdates(currentExecutionId);
      }
      
      // 🔥 P0-3: 使用增量更新，轮询间隔改为3秒（原1秒过于频繁）
      const interval = setInterval(() => {
        const urlParams = new URLSearchParams(window.location.search);
        const currentExecutionId = urlParams.get('executionId');
        
        if (!currentExecutionId) {
          console.log('⚠️ [进度查询] URL中没有executionId，停止轮询');
          setAutoRefresh(false);
          return;
        }
        
        // 🔥 使用增量更新API（带失败退避机制）
        loadIncrementalUpdates(currentExecutionId);
      }, retryDelay); // 🔥 P0-3: 使用动态延迟（失败后自动延长）
      
      return () => {
        console.log('🧹 [进度查询] 清理定时器');
        clearInterval(interval);
      };
    }
  }, [autoRefresh, isInitialized, attackChainExecution, executionNotFound, retryDelay, loadIncrementalUpdates, addTask, currentExecutionId, executionId, projectId, updateTask]); // 🔥 P0-3: 添加retryDelay依赖

  const normalizedExecutionStatus = String(attackChainExecution?.status || '').toLowerCase();
  const executionStatusColor = executionNotFound ? 'error' : getExecutionStatusColor(normalizedExecutionStatus);
  const executionStatusLabel = executionNotFound ? '执行不存在' : getExecutionStatusLabel(normalizedExecutionStatus);
  const visibleRuntimeLogs = runtimeLogs.slice(-PROJECT_RUNTIME_RENDER_LIMIT);
  const executionIsActive = isActiveExecutionStatus(normalizedExecutionStatus);
  const canGracefullyStopExecution = Boolean(
    currentExecutionId &&
    executionIsActive &&
    ['pending', 'queued', 'running'].includes(normalizedExecutionStatus),
  );
  const canForceStopExecution = Boolean(currentExecutionId && executionIsActive && normalizedExecutionStatus === 'stopping');
  const isForceStoppingExecution = Boolean(currentExecutionId && executionIsActive && normalizedExecutionStatus === 'force_stopping');
  const selectedNodeStatus = selectedNodeId ? getNodeStatus(selectedNodeId) : undefined;
  const selectedNodeCountSummary = selectedNodeId
    ? getProgressNodeCountSummary(
        selectedNodeId,
        parsedChain?.executionFlow || attackChain?.tool_nodes,
        attackChainExecution?.nodes,
        attackChainExecution?.node_results,
      )
    : undefined;
  const selectedNodeProgress = selectedNodeId
    ? getProgressNodeProgress(
        selectedNodeId,
        parsedChain?.executionFlow || attackChain?.tool_nodes,
        attackChainExecution?.nodes,
        attackChainExecution?.node_results,
        attackChainExecution,
      )
    : 0;
  const selectedNodeStatusLabel = getNodeStatusLabel(selectedNodeStatus);
  const selectedNodeFailureDisplay = (() => {
    const error = String(selectedNodeData?.error || '').trim();
    return error ? `执行失败：${error}` : '执行失败';
  })();

  const getSelectedNodeInputDisplay = () => {
    if (!currentExecutionId) {
      return '请先启动攻击链执行';
    }

    if (!selectedNodeData) {
      return '左侧选择节点查看输入';
    }

    if (selectedNodeStatus === 'pending' && !selectedNodeData.input_data) {
      return '等待执行';
    }

    if (selectedNodeStatus === 'failed') {
      return selectedNodeFailureDisplay;
    }

    if (selectedNodeStatus === 'running' && !selectedNodeData.input_data) {
      return '执行中';
    }

    return formatInputData(selectedNodeData.input_data);
  };

  const getSelectedNodeOutputDisplay = () => {
    if (!currentExecutionId) {
      return '请先启动攻击链执行';
    }

    if (!selectedNodeData) {
      return '左侧选择节点查看输出';
    }

    const outputData = selectedNodeData.output_data;

    if (selectedNodeStatus === 'pending' && !hasVisibleOutputData(outputData, selectedNodeData?.name)) {
      return '等待执行';
    }

    if (selectedNodeStatus === 'failed') {
      return selectedNodeFailureDisplay;
    }

    if (selectedNodeStatus === 'running' && !hasVisibleOutputData(outputData, selectedNodeData?.name)) {
      return '执行中';
    }

    return formatProgressNodeOutput(outputData, selectedNodeData?.name);
  };

  return !isInitialized ? (
    <div className="app-shell-loader">
      <Spin size="large" />
      <span>加载执行进度</span>
    </div>
  ) : (
    <AppPageShell
      className="progress-page-shell"
      title="项目执行进度"
      meta={
        <>
          <span>项目 {Array.isArray(projectId) ? projectId[0] : projectId || '-'}</span>
          <span>执行 {currentExecutionId || '-'}</span>
          <span>步骤 {attackChain?.tool_nodes?.length || 0}</span>
        </>
      }
      badges={<Tag color={executionStatusColor}>{executionStatusLabel}</Tag>}
    >
      <div className="app-inline-stack">
        <div className="app-toolbar-row app-toolbar-row-tight app-toolbar-row-borderless">
          <div className="app-toolbar-cluster">
            <span>项目 {Array.isArray(projectId) ? projectId[0] : projectId || '-'}</span>
            <span>执行 {currentExecutionId || '-'}</span>
            <span>步骤 {attackChain?.tool_nodes?.length || 0}</span>
          </div>
          <div className="app-toolbar-cluster">
            <Button size="small" icon={<ReloadOutlined spin={loading} />} onClick={() => loadAttackChainExecution(currentExecutionId || undefined)}>
              刷新
            </Button>
            <Button
              size="small"
              type={autoRefresh ? 'primary' : 'default'}
              disabled={!currentExecutionId || executionNotFound}
              onClick={() => setAutoRefresh(!autoRefresh)}
            >
              {autoRefresh ? '自动刷新' : '恢复轮询'}
            </Button>
            {!currentExecutionId ? (
              <Button size="small" onClick={() => router.push(`/projects/${projectId}/info-gathering`)}>
                启动攻击链
              </Button>
            ) : null}
            {canGracefullyStopExecution ? (
              <Button size="small" danger icon={<PauseCircleOutlined />} onClick={() => requestStopExecution(currentExecutionId!, false)}>
                停止执行
              </Button>
            ) : null}
            {canForceStopExecution || isForceStoppingExecution ? (
              <Button
                size="small"
                danger
                icon={<PauseCircleOutlined />}
                disabled={isForceStoppingExecution}
                onClick={() => requestStopExecution(currentExecutionId!, true)}
              >
                {isForceStoppingExecution ? '正在强制停止' : '强制停止'}
              </Button>
            ) : null}
            <Button size="small" type="primary" icon={<FileTextOutlined />} onClick={() => router.push(`/projects/${projectId}/settlement`)} className="tool-page-primary-btn">
              结算报告
            </Button>
          </div>
        </div>
        {!currentExecutionId ? (
          <div className="app-message-strip warn">
            <ExclamationCircleOutlined style={{ color: '#f59e0b', fontSize: 16, flexShrink: 0 }} />
            <div className="app-message-copy">
              <div className="app-message-title">未检测到执行</div>
              <div className="app-message-text">
                先在信息收集页启动攻击链，再回到这里查看实时进度。
              </div>
            </div>
            <Button size="small" onClick={() => router.push(`/projects/${projectId}/info-gathering`)}>
              去启动
            </Button>
          </div>
        ) : null}

        {attackChainExecution?.status === 'interrupted' ? (
          <div className="app-message-strip error">
            <ExclamationCircleOutlined style={{ color: '#ef4444', fontSize: 15, flexShrink: 0 }} />
            <div className="app-message-copy">
              <div className="app-message-title">执行已中断</div>
              <div className="app-message-text">
                当前展示的是中断前的最后快照，请重新启动。
              </div>
            </div>
          </div>
        ) : null}

        <div className="app-split-layout">
          <div className="app-split-column primary">
            <div className="tool-pane">
              <div className="tool-pane-header">
                <div className="tool-pane-title">
                  <PlayCircleOutlined />
                  <span>执行流程</span>
                </div>
                <div className="tool-pane-meta">
                  <span>{attackChain?.tool_nodes?.length || 0} 步</span>
                </div>
              </div>
              <div className="tool-pane-body progress-pane-body progress-pane-body-flow">
                {loading && !attackChainExecution ? (
                  <div className="tool-empty-state">
                    <Spin indicator={<LoadingOutlined style={{ fontSize: 20, color: 'var(--primary)' }} />} />
                    <div>加载执行流程...</div>
                  </div>
                ) : attackChain?.tool_nodes ? (
                  renderUnifiedAttackChainFlow()
                ) : (
                  <div className="tool-empty-state">
                    <ExclamationCircleOutlined style={{ fontSize: 24, marginBottom: 8 }} />
                    <div>暂无攻击链数据</div>
                  </div>
                )}
              </div>
            </div>
          </div>

          <div className="app-split-column secondary">
            <div className="tool-pane">
              <div className="tool-pane-header">
                <div className="tool-pane-title">
                  <CodeOutlined />
                  <span>{selectedNodeData?.name || '执行详情'}</span>
                </div>
                <div className="tool-pane-meta">
                  {selectedNodeId ? (
                    <>
                      <span>状态 {selectedNodeStatusLabel}</span>
                      <span>进度 {formatProgressPercent(selectedNodeProgress)}%</span>
                      {selectedNodeCountSummary?.total ? (
                        <span>{Math.min(selectedNodeCountSummary.completed || 0, selectedNodeCountSummary.total)}/{selectedNodeCountSummary.total}</span>
                      ) : null}
                    </>
                  ) : (
                    <span>左侧选择节点查看输出</span>
                  )}
                </div>
              </div>
              <div className="tool-pane-body progress-pane-body progress-pane-body-detail">
                {(selectedNodeId || visibleRuntimeLogs.length > 0) ? (
                  <div className="app-terminal-stack">
                    {selectedNodeId ? (
                      <>
                        <div className={PROGRESS_TERMINAL_BLOCK_CLASS_NAMES.input}>
                          <div className="tool-pane-meta">
                            <span>输入</span>
                          </div>
                          <div className="app-terminal-box progress-terminal input">{getSelectedNodeInputDisplay()}</div>
                        </div>

                        <div className={PROGRESS_TERMINAL_BLOCK_CLASS_NAMES.output}>
                          <div className="tool-pane-meta">
                            <span>输出</span>
                          </div>
                          <div className="app-terminal-box progress-terminal output">{getSelectedNodeOutputDisplay()}</div>
                        </div>
                      </>
                    ) : null}

                    <div className="progress-terminal-block runtime">
                      <div className="tool-pane-meta">
                        <span>运行日志</span>
                        <span>{runtimeLogs.length} 条</span>
                      </div>
                      <div className="app-terminal-box progress-terminal runtime">
                        {visibleRuntimeLogs.length ? (
                          visibleRuntimeLogs.map((log, index) => (
                            <div key={`${log.timestamp || 0}-${index}`} className="progress-runtime-log-row">
                              <span>{formatRuntimeLogTime(log.timestamp)}</span>
                              <span>[{(log.level || 'info').toUpperCase()}]</span>
                              {log.stage ? <span>[{log.stage}]</span> : null}
                              <span>{log.message}</span>
                            </div>
                          ))
                        ) : (
                          <span>暂无工具运行日志，等待 worker 写入 task runtime 事件...</span>
                        )}
                      </div>
                    </div>
                  </div>
                ) : (
                  <div className="app-panel-placeholder">
                    <div className="progress-detail-placeholder">
                      <CodeOutlined className="progress-detail-icon" />
                      <div>左侧选择节点查看输入与输出</div>
                    </div>
                  </div>
                )}
              </div>
            </div>
          </div>
        </div>
      </div>
    </AppPageShell>
  );
}
