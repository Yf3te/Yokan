export interface DuplicateDetectionProgress {
  current: number;
  total: number;
  status: string;
  message: string;
  found_duplicates: number;
}

export const DEFAULT_DUPLICATE_DETECTION_PROGRESS: DuplicateDetectionProgress = {
  current: 0,
  total: 0,
  status: 'idle',
  message: '',
  found_duplicates: 0,
};

const TERMINAL_STATUSES = new Set(['idle', 'completed', 'failed', 'error', 'stopped']);

export function isDuplicateDetectionActive(
  detecting: boolean,
  progress: Pick<DuplicateDetectionProgress, 'status'> | null | undefined,
): boolean {
  if (!detecting) return false;
  return !TERMINAL_STATUSES.has(progress?.status || 'idle');
}

export function shouldRetryDuplicateDetection(message: string | undefined): boolean {
  if (!message) return false;
  return /已有检测任务|正在进行|进行中|in progress|already.*running/i.test(message);
}

export function normalizeDuplicateDetectionProgress(
  data: any,
  previous: DuplicateDetectionProgress = DEFAULT_DUPLICATE_DETECTION_PROGRESS,
): DuplicateDetectionProgress {
  const current = Number(data?.current ?? previous.current ?? 0);
  const total = Number(data?.total ?? previous.total ?? 0);
  const explicitProgress = Number(data?.progress ?? 0);
  const inferredCurrent = total > 0 && explicitProgress > 0
    ? Math.min(total, Math.round((explicitProgress / 100) * total))
    : current;

  return {
    current: inferredCurrent,
    total,
    status: data?.status || 'running',
    message: data?.message || previous.message || '',
    found_duplicates: Number(data?.found_duplicates ?? previous.found_duplicates ?? 0),
  };
}

export function buildDuplicateDetectionResultProgress(
  data: any,
  previous: DuplicateDetectionProgress = DEFAULT_DUPLICATE_DETECTION_PROGRESS,
): DuplicateDetectionProgress {
  const total = Number(data?.stats?.total_pocs ?? previous.total ?? 0);
  const duplicates = Array.isArray(data?.duplicates) ? data.duplicates.length : previous.found_duplicates;

  return {
    current: total || previous.current || 0,
    total,
    status: 'completed',
    message: data?.message || `检测完成！发现 ${duplicates || 0} 组重复POC`,
    found_duplicates: duplicates || 0,
  };
}
