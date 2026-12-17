export interface ProgressNodeReference {
  id: string;
  name?: string;
  inputs?: string[];
  waitFor?: string[];
  isSyncPoint?: boolean;
}

export interface ProgressExecutionNodeRecord {
  id: string;
  name?: string;
  status?: string;
  progress?: number;
  progress_detail?: ProgressNodeProgressDetail;
  input_data?: unknown;
  output_data?: unknown;
  error?: string;
}

export interface ProgressNodeResultRecord {
  success?: boolean;
  error?: string;
  progress?: number;
  progress_detail?: ProgressNodeProgressDetail;
  input_data?: unknown;
  output_data?: unknown;
  data?: unknown;
}

export interface ProgressNodeProgressDetail {
  completed?: number;
  total?: number;
  message?: string;
}

export interface ProgressExecutionStateRecord {
  status?: string;
  progress?: number;
  current_step?: number | string;
  nodes?: ProgressExecutionNodeRecord[] | null;
  node_results?: Record<string, ProgressNodeResultRecord> | null;
  attack_chain?: unknown;
}

export interface ProgressIncrementalUpdate {
  data_type?: string;
  payload?: Record<string, unknown> | null;
  timestamp?: number;
}

export const PROGRESS_TERMINAL_BLOCK_CLASS_NAMES = {
  input: 'app-terminal-block app-terminal-block-input',
  output: 'app-terminal-block app-terminal-block-output',
} as const;

interface ProgressIncrementalSyncOptions {
  executionStatus?: string;
  progress?: number;
  updatesLength: number;
  consecutiveEmptyPolls: number;
  lastSince: number;
  now: number;
  lastFullResyncAt: number;
}

interface ProgressIncrementalSyncDecision {
  shouldForceFullResync: boolean;
  nextConsecutiveEmptyPolls: number;
  nextSince: number;
  nextLastFullResyncAt: number;
}

const PROGRESS_EMPTY_INCREMENTAL_LIMIT = 3;
const PROGRESS_FULL_RESYNC_COOLDOWN_MS = 15000;

export function evaluateProgressIncrementalSync(
  options: ProgressIncrementalSyncOptions,
): ProgressIncrementalSyncDecision {
  const {
    executionStatus,
    progress = 0,
    updatesLength,
    consecutiveEmptyPolls,
    lastSince,
    now,
    lastFullResyncAt,
  } = options;

  if (updatesLength > 0) {
    return {
      shouldForceFullResync: false,
      nextConsecutiveEmptyPolls: 0,
      nextSince: lastSince,
      nextLastFullResyncAt: lastFullResyncAt,
    };
  }

  const normalizedStatus = String(executionStatus || '').toLowerCase();
  const isActive = normalizedStatus === 'pending' || normalizedStatus === 'queued' || normalizedStatus === 'running';
  const isStuck = normalizedStatus === 'pending' || normalizedStatus === 'queued' || progress === 0;

  if (!isActive || !isStuck) {
    return {
      shouldForceFullResync: false,
      nextConsecutiveEmptyPolls: 0,
      nextSince: lastSince,
      nextLastFullResyncAt: lastFullResyncAt,
    };
  }

  const nextConsecutiveEmptyPolls = consecutiveEmptyPolls + 1;
  const canForceFullResync =
    nextConsecutiveEmptyPolls >= PROGRESS_EMPTY_INCREMENTAL_LIMIT &&
    now-lastFullResyncAt >= PROGRESS_FULL_RESYNC_COOLDOWN_MS;

  if (!canForceFullResync) {
    return {
      shouldForceFullResync: false,
      nextConsecutiveEmptyPolls,
      nextSince: lastSince,
      nextLastFullResyncAt: lastFullResyncAt,
    };
  }

  return {
    shouldForceFullResync: true,
    nextConsecutiveEmptyPolls: 0,
    nextSince: 0,
    nextLastFullResyncAt: now,
  };
}

function hasPayload(value: unknown): boolean {
  if (Array.isArray(value)) {
    return value.length > 0;
  }
  return value !== null && value !== undefined && value !== '';
}

function preferProgressPayload(currentValue: unknown, patchValue: unknown): unknown {
  if (hasPayload(patchValue)) {
    return patchValue;
  }

  if (patchValue === null) {
    return currentValue;
  }

  if (patchValue === undefined) {
    return currentValue;
  }

  if (
    (patchValue === '' || (Array.isArray(patchValue) && patchValue.length === 0)) &&
    hasPayload(currentValue)
  ) {
    return currentValue;
  }

  return patchValue;
}

function parseProgressCountValue(value: unknown): number {
  if (typeof value === 'number' && Number.isFinite(value)) {
    return Math.max(0, Math.floor(value));
  }
  if (typeof value === 'string') {
    const parsed = Number(value.trim());
    if (Number.isFinite(parsed)) {
      return Math.max(0, Math.floor(parsed));
    }
  }
  return 0;
}

function normalizeProgressDetail(detail?: ProgressNodeProgressDetail | null): ProgressNodeProgressDetail | undefined {
  if (!detail) {
    return undefined;
  }

  const completed = parseProgressCountValue(detail.completed);
  const total = parseProgressCountValue(detail.total);
  const message = typeof detail.message === 'string' ? detail.message : undefined;

  if (completed <= 0 && total <= 0 && !message) {
    return undefined;
  }

  return { completed, total, message };
}

function mergeProgressDetail(
  currentDetail?: ProgressNodeProgressDetail | null,
  patchDetail?: ProgressNodeProgressDetail | null,
): ProgressNodeProgressDetail | undefined {
  const current = normalizeProgressDetail(currentDetail);
  const patch = normalizeProgressDetail(patchDetail);

  if (!current && !patch) {
    return undefined;
  }
  if (!current) {
    return patch;
  }
  if (!patch) {
    return current;
  }

  return {
    completed: Math.max(current.completed || 0, patch.completed || 0),
    total: Math.max(current.total || 0, patch.total || 0),
    message: patch.message || current.message,
  };
}

function progressExecutionStatusRank(status?: string): number {
  switch (String(status || '').toLowerCase()) {
    case 'completed':
    case 'failed':
    case 'interrupted':
    case 'stopped':
      return 6;
    case 'force_stopping':
      return 5;
    case 'stopping':
      return 4;
    case 'running':
      return 3;
    case 'pending':
    case 'queued':
      return 2;
    default:
      return 0;
  }
}

function preferProgressStatus(currentStatus?: string, incomingStatus?: string): string {
  const currentNormalized = String(currentStatus || '').toLowerCase();
  const incomingNormalized = String(incomingStatus || '').toLowerCase();

  if (!incomingNormalized) {
    return currentStatus || '';
  }
  if (!currentNormalized) {
    return incomingStatus || '';
  }

  return progressExecutionStatusRank(currentNormalized) >= progressExecutionStatusRank(incomingNormalized)
    ? currentStatus || currentNormalized
    : incomingStatus || incomingNormalized;
}

function parseProgressCurrentStepIndex(currentStep?: number | string): number | null {
  if (typeof currentStep === 'number' && Number.isFinite(currentStep)) {
    return currentStep;
  }

  if (typeof currentStep === 'string') {
    const trimmed = currentStep.trim();
    if (!trimmed) {
      return null;
    }

    const numericValue = Number(trimmed);
    if (Number.isFinite(numericValue)) {
      return numericValue;
    }
  }

  return null;
}

function findProgressNodeIdByCurrentStepText(
  currentStep: string,
  chainNodes?: ProgressNodeReference[] | null,
): string | null {
  if (!chainNodes?.length) {
    return null;
  }

  const trimmed = currentStep.trim();
  if (!trimmed) {
    return null;
  }

  const matchedNode = [...chainNodes]
    .filter((node) => node.name && trimmed.includes(node.name))
    .sort((left, right) => (right.name?.length || 0) - (left.name?.length || 0))[0];

  return matchedNode?.id || null;
}

export function preferProgressCurrentStep(
  currentStep?: number | string,
  incomingStep?: number | string,
): number | string | undefined {
  if (incomingStep == null || incomingStep === '') {
    return currentStep;
  }

  const currentIndex = parseProgressCurrentStepIndex(currentStep);
  const incomingIndex = parseProgressCurrentStepIndex(incomingStep);

  if (currentIndex != null && incomingIndex != null) {
    return currentIndex >= incomingIndex ? currentStep : incomingStep;
  }

  if (incomingIndex != null) {
    return incomingStep;
  }

  if (currentIndex != null) {
    return currentStep;
  }

  return incomingStep || currentStep;
}

export function mergeProgressExecutionState<T extends ProgressExecutionStateRecord>(
  currentState: T,
  patch: Partial<T>,
): T {
  const mergedStatus = preferProgressStatus(currentState.status, patch.status);
  const mergedProgress =
    String(mergedStatus || '').toLowerCase() === 'completed'
      ? 100
      : Math.max(
          clampProgressValue(currentState.progress),
          clampProgressValue(patch.progress),
        );

  return {
    ...currentState,
    ...patch,
    status: mergedStatus,
    progress: mergedProgress,
    current_step: preferProgressCurrentStep(currentState.current_step, patch.current_step),
  };
}

export function extractProgressIncrementalUpdates(response: unknown): ProgressIncrementalUpdate[] {
  if (!response || typeof response !== 'object') {
    return [];
  }

  const outer = response as Record<string, unknown>;
  const candidates = [outer, outer.data].filter(
    (candidate): candidate is Record<string, unknown> => Boolean(candidate && typeof candidate === 'object'),
  );

  for (const candidate of candidates) {
    if (candidate.success === false) {
      continue;
    }
    const data = candidate.data && typeof candidate.data === 'object'
      ? candidate.data as Record<string, unknown>
      : candidate;
    if (Array.isArray(data.updates)) {
      return data.updates as ProgressIncrementalUpdate[];
    }
  }

  return [];
}

export function reduceProgressExecutionIncrementalUpdates<T extends ProgressExecutionStateRecord>(
  currentState: T,
  updates: ProgressIncrementalUpdate[],
): T {
  const mergePatch = (state: T, patch: Partial<ProgressExecutionStateRecord>) =>
    mergeProgressExecutionState(state, patch as Partial<T>);

  return updates.reduce((state, update) => {
    const payload = update.payload || {};
    switch (String(update.data_type || '').toLowerCase()) {
      case 'execution_status':
        return mergePatch(state, {
          status: typeof payload.status === 'string' ? payload.status : undefined,
          progress: typeof payload.progress === 'number' ? payload.progress : undefined,
          current_step: typeof payload.current_step === 'string' || typeof payload.current_step === 'number'
            ? payload.current_step
            : undefined,
        });
      case 'execution_complete':
        return mergePatch(state, { status: 'completed', progress: 100 });
      case 'execution_failed':
        return mergePatch(state, { status: 'failed' });
      case 'execution_stopped':
        return mergePatch(state, {
          status: 'stopped',
          current_step: typeof payload.current_step === 'string' || typeof payload.current_step === 'number'
            ? payload.current_step
            : undefined,
        });
      default:
        return state;
    }
  }, currentState);
}

export function mergeProgressExecutionNodeRecord<T extends ProgressExecutionNodeRecord>(
  currentNode: T,
  patch: Partial<T>,
): T {
  const mergedStatus = preferProgressStatus(currentNode.status, patch.status);
  const mergedProgress =
    String(mergedStatus || '').toLowerCase() === 'completed'
      ? 100
      : Math.max(
          clampProgressValue(currentNode.progress),
          clampProgressValue(patch.progress),
        );

  return {
    ...currentNode,
    ...patch,
    id: patch.id || currentNode.id,
    name: patch.name || currentNode.name,
    status: mergedStatus,
    progress: mergedProgress,
    progress_detail: mergeProgressDetail(currentNode.progress_detail, patch.progress_detail),
    input_data: preferProgressPayload(currentNode.input_data, patch.input_data),
    output_data: preferProgressPayload(currentNode.output_data, patch.output_data),
    error: patch.error || currentNode.error,
  };
}

function countAdvancedProgressNodes(snapshot?: ProgressExecutionStateRecord | null): number {
  const nodes = snapshot?.nodes || [];
  let advancedCount = 0;
  for (const node of nodes) {
    const status = String(node?.status || '').toLowerCase();
    if (status === 'running' || status === 'completed' || status === 'failed') {
      advancedCount += 1;
      continue;
    }
    if ((node?.progress || 0) > 0 || hasMeaningfulNodeData(node)) {
      advancedCount += 1;
    }
  }
  return advancedCount;
}

function inferCurrentRunningNodeId(
  chainNodes?: ProgressNodeReference[] | null,
  executionNodes?: ProgressExecutionNodeRecord[] | null,
  nodeResults?: Record<string, ProgressNodeResultRecord> | null,
  executionState?: ProgressExecutionStateRecord | null,
): string | null {
  if (String(executionState?.status || '').toLowerCase() !== 'running') {
    return null;
  }

  const rawCurrentStep = executionState?.current_step;
  const currentStep = parseProgressCurrentStepIndex(rawCurrentStep);
  const currentStepNodeId =
    typeof rawCurrentStep === 'string'
      ? findProgressNodeIdByCurrentStepText(rawCurrentStep, chainNodes)
      : null;
  const currentStepNode =
    currentStepNodeId && Array.isArray(chainNodes)
      ? chainNodes.find((node) => node.id === currentStepNodeId) || null
      : Array.isArray(chainNodes) && currentStep != null && currentStep >= 0 && currentStep < chainNodes.length
        ? chainNodes[currentStep]
        : null;

  if (!Array.isArray(chainNodes) || (!currentStepNode && currentStepNodeId == null)) {
    return null;
  }

  const explicitRunningNode = chainNodes.find((node) => {
    const executionNode = resolveExecutionNodeByChainNode(node.id, chainNodes, executionNodes);
    if (String(executionNode?.status || '').toLowerCase() === 'running') {
      return true;
    }
    const resultKey = executionNode?.id || node.id;
    const result = nodeResults?.[resultKey] ?? nodeResults?.[node.id];
    return result?.success !== true && result?.success !== false && Boolean(result);
  });
  if (explicitRunningNode) {
    return explicitRunningNode.id;
  }

  const candidate = currentStepNode;
  if (!candidate) {
    return null;
  }

  const executionNode = resolveExecutionNodeByChainNode(candidate.id, chainNodes, executionNodes);
  const candidateStatus = String(executionNode?.status || '').toLowerCase();
  if (candidateStatus === 'completed' || candidateStatus === 'failed') {
    return null;
  }

  return candidate.id;
}

export function hasMeaningfulNodeData(node?: ProgressExecutionNodeRecord | null): boolean {
  if (!node) {
    return false;
  }
  return hasPayload(node.input_data) || hasPayload(node.output_data) || Boolean(node.error);
}

export function resolveExecutionNodeByChainNode(
  nodeId: string,
  chainNodes?: ProgressNodeReference[] | null,
  executionNodes?: ProgressExecutionNodeRecord[] | null,
): ProgressExecutionNodeRecord | undefined {
  if (!nodeId || !executionNodes?.length) {
    return undefined;
  }

  const exactMatch = executionNodes.find((node) => node.id === nodeId);
  if (exactMatch) {
    return exactMatch;
  }

  const chainNodeName = chainNodes?.find((node) => node.id === nodeId)?.name;
  if (!chainNodeName) {
    return executionNodes.find((node) => node.name === nodeId);
  }

  const payloadMatch = executionNodes.find((node) => node.name === chainNodeName && hasMeaningfulNodeData(node));
  if (payloadMatch) {
    return payloadMatch;
  }

  return executionNodes.find((node) => node.name === chainNodeName);
}

export function getProgressNodeStatus(
  nodeId: string,
  chainNodes?: ProgressNodeReference[] | null,
  executionNodes?: ProgressExecutionNodeRecord[] | null,
  nodeResults?: Record<string, ProgressNodeResultRecord> | null,
  executionState?: ProgressExecutionStateRecord | null,
): 'pending' | 'running' | 'completed' | 'failed' {
  const executionNode = resolveExecutionNodeByChainNode(nodeId, chainNodes, executionNodes);
  if (executionNode?.status) {
    const explicitStatus = String(executionNode.status).toLowerCase();
    if (
      explicitStatus === 'pending' &&
      inferCurrentRunningNodeId(chainNodes, executionNodes, nodeResults, executionState) === nodeId
    ) {
      return 'running';
    }
    return executionNode.status as 'pending' | 'running' | 'completed' | 'failed';
  }

  const resultKey = executionNode?.id || nodeId;
  const result = nodeResults?.[resultKey] ?? nodeResults?.[nodeId];
  if (result) {
    if (result.success === true) return 'completed';
    if (result.success === false && result.error) return 'failed';
    return 'running';
  }

  if (inferCurrentRunningNodeId(chainNodes, executionNodes, nodeResults, executionState) === nodeId) {
    return 'running';
  }

  return 'pending';
}

function clampProgressValue(progress?: number): number {
  if (typeof progress !== 'number' || Number.isNaN(progress)) {
    return 0;
  }
  return Math.max(0, Math.min(100, progress));
}

export function getProgressNodeCountSummary(
  nodeId: string,
  chainNodes?: ProgressNodeReference[] | null,
  executionNodes?: ProgressExecutionNodeRecord[] | null,
  nodeResults?: Record<string, ProgressNodeResultRecord> | null,
): ProgressNodeProgressDetail | undefined {
  const executionNode = resolveExecutionNodeByChainNode(nodeId, chainNodes, executionNodes);
  const resultKey = executionNode?.id || nodeId;
  const result = nodeResults?.[resultKey] ?? nodeResults?.[nodeId];

  const mergedDetail = mergeProgressDetail(executionNode?.progress_detail, result?.progress_detail);
  if (!mergedDetail) {
    return undefined;
  }

  const normalizedStatus = String(executionNode?.status || (result?.success === true ? 'completed' : '')).toLowerCase();
  if (normalizedStatus === 'completed' && (mergedDetail.total || 0) > 0) {
    mergedDetail.completed = mergedDetail.total;
  }
  if ((mergedDetail.total || 0) > 0 && (mergedDetail.completed || 0) > (mergedDetail.total || 0)) {
    mergedDetail.completed = mergedDetail.total;
  }

  return mergedDetail;
}

export function getProgressNodeProgress(
  nodeId: string,
  chainNodes?: ProgressNodeReference[] | null,
  executionNodes?: ProgressExecutionNodeRecord[] | null,
  nodeResults?: Record<string, ProgressNodeResultRecord> | null,
  executionState?: ProgressExecutionStateRecord | null,
): number {
  const executionNode = resolveExecutionNodeByChainNode(nodeId, chainNodes, executionNodes);
  const status = getProgressNodeStatus(
    nodeId,
    chainNodes,
    executionNodes,
    nodeResults,
    executionState,
  );

  if (status === 'completed') {
    return 100;
  }

  const progressDetail = getProgressNodeCountSummary(
    nodeId,
    chainNodes,
    executionNodes,
    nodeResults,
  );
  if ((progressDetail?.total || 0) > 0) {
    return clampProgressValue(((progressDetail?.completed || 0) / (progressDetail?.total || 1)) * 100);
  }

  const resultKey = executionNode?.id || nodeId;
  const result = nodeResults?.[resultKey] ?? nodeResults?.[nodeId];
  const explicitProgress = Math.max(
    clampProgressValue(executionNode?.progress),
    clampProgressValue(result?.progress),
  );

  if (explicitProgress > 0) {
    return explicitProgress;
  }

  return 0;
}

export function pickPreferredProgressNodeId(
  chainNodes?: ProgressNodeReference[] | null,
  executionNodes?: ProgressExecutionNodeRecord[] | null,
  nodeResults?: Record<string, ProgressNodeResultRecord> | null,
  executionState?: ProgressExecutionStateRecord | null,
): string | null {
  if (!chainNodes?.length) {
    return null;
  }

  const statusFor = (nodeId: string) =>
    getProgressNodeStatus(nodeId, chainNodes, executionNodes, nodeResults, executionState);
  const hasUsefulDataFor = (nodeId: string) => {
    const executionNode = resolveExecutionNodeByChainNode(nodeId, chainNodes, executionNodes);
    if (hasMeaningfulNodeData(executionNode)) {
      return true;
    }

    const resultKey = executionNode?.id || nodeId;
    const result = nodeResults?.[resultKey] ?? nodeResults?.[nodeId];
    return Boolean(result && (hasPayload(result.input_data) || hasPayload(result.output_data) || hasPayload(result.data) || result.error));
  };

  const runningNode = chainNodes.find((node) => statusFor(node.id) === 'running');
  if (runningNode) {
    return runningNode.id;
  }

  const finishedWithDataNode = chainNodes.find((node) => {
    const status = statusFor(node.id);
    return (status === 'completed' || status === 'failed') && hasUsefulDataFor(node.id);
  });
  if (finishedWithDataNode) {
    return finishedWithDataNode.id;
  }

  const finishedNode = chainNodes.find((node) => {
    const status = statusFor(node.id);
    return status === 'completed' || status === 'failed';
  });
  if (finishedNode) {
    return finishedNode.id;
  }

  return chainNodes[0].id;
}

export function preferProgressExecutionSnapshot<T extends ProgressExecutionStateRecord>(
  currentSnapshot: T | null | undefined,
  incomingSnapshot: T | null | undefined,
): T | null {
  if (!currentSnapshot && !incomingSnapshot) {
    return null;
  }
  if (!currentSnapshot) {
    return incomingSnapshot || null;
  }
  if (!incomingSnapshot) {
    return currentSnapshot;
  }

  const currentCandidate = {
    statusRank: progressExecutionStatusRank(currentSnapshot.status),
    progress: currentSnapshot.progress || 0,
    currentStep: Number(currentSnapshot.current_step || 0) || 0,
    advancedNodes: countAdvancedProgressNodes(currentSnapshot),
  };
  const incomingCandidate = {
    statusRank: progressExecutionStatusRank(incomingSnapshot.status),
    progress: incomingSnapshot.progress || 0,
    currentStep: Number(incomingSnapshot.current_step || 0) || 0,
    advancedNodes: countAdvancedProgressNodes(incomingSnapshot),
  };

  const currentWins =
    currentCandidate.statusRank > incomingCandidate.statusRank ||
    (currentCandidate.statusRank === incomingCandidate.statusRank &&
      currentCandidate.progress > incomingCandidate.progress) ||
    (currentCandidate.statusRank === incomingCandidate.statusRank &&
      currentCandidate.progress === incomingCandidate.progress &&
      currentCandidate.currentStep > incomingCandidate.currentStep) ||
    (currentCandidate.statusRank === incomingCandidate.statusRank &&
      currentCandidate.progress === incomingCandidate.progress &&
      currentCandidate.currentStep === incomingCandidate.currentStep &&
      currentCandidate.advancedNodes >= incomingCandidate.advancedNodes);

  const preferred = currentWins ? currentSnapshot : incomingSnapshot;
  const fallback = currentWins ? incomingSnapshot : currentSnapshot;

  return {
    ...fallback,
    ...preferred,
    attack_chain: preferred.attack_chain || fallback.attack_chain,
    nodes: preferred.nodes?.length ? preferred.nodes : fallback.nodes,
    node_results:
      preferred.node_results && Object.keys(preferred.node_results).length > 0
        ? preferred.node_results
        : fallback.node_results,
  };
}


export function getProgressNodeWaitingText(
  node: ProgressNodeReference,
  status: 'pending' | 'running' | 'completed' | 'failed',
): string {
  if (status === 'running') {
    return '执行中';
  }
  if (status === 'completed') {
    return '已完成';
  }
  if (status === 'failed') {
    return '执行失败';
  }

  if (!node.inputs || node.inputs.length === 0) {
    return '就绪';
  }

  const inputNodeNames = node.inputs.map((inputId) => inputId);
  if (inputNodeNames.length === 1) {
    return `待完成${inputNodeNames[0]}`;
  }
  if (inputNodeNames.length > 1) {
    return `待完成${inputNodeNames.join('+')}`;
  }
  return '配置中';
}

export function formatProgressPercent(value?: number): string {
  if (typeof value !== 'number' || Number.isNaN(value)) {
    return '0';
  }
  const clamped = Math.max(0, Math.min(100, value));
  return String(Math.round(clamped));
}

export function getProgressNodeStatusText(
  node: ProgressNodeReference,
  status: 'pending' | 'running' | 'completed' | 'failed',
  progress?: number,
  progressDetail?: ProgressNodeProgressDetail,
): string {
  const safeProgress = Math.max(0, Math.min(100, progress || 0));
  const completedCount = parseProgressCountValue(progressDetail?.completed);
  const totalCount = parseProgressCountValue(progressDetail?.total);
  const countText = totalCount > 0 ? `${Math.min(completedCount, totalCount)}/${totalCount}` : '';

  if (status === 'running') {
    if (countText) {
      return `已完成 ${countText}`;
    }
    return safeProgress > 0 ? `执行中 ${formatProgressPercent(safeProgress)}%` : '执行中';
  }
  if (status === 'completed') {
    if (countText) {
      return `已完成 ${totalCount}/${totalCount}`;
    }
    return '已完成 100%';
  }
  if (status === 'failed') {
    if (countText) {
      return `失败于 ${countText}`;
    }
    return safeProgress > 0 ? `失败于 ${formatProgressPercent(safeProgress)}%` : '执行失败';
  }

  return getProgressNodeWaitingText(node, status);
}

export function shouldShowProgressNodeWaitNote(
  node: ProgressNodeReference,
  status: 'pending' | 'running' | 'completed' | 'failed',
): boolean {
  return status === 'pending' && Boolean(node.isSyncPoint && node.waitFor?.length);
}
