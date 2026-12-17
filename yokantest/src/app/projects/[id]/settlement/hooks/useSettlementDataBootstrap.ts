interface SettlementBootstrapState {
  projectName: string;
  projectStatus: string;
  latestExecutionId: string;
  shouldUseSummaryRefresh: boolean;
  shouldHydrateStructuredResults: boolean;
}

export type SettlementSummaryCounts = Record<string, number | string | null | undefined>;

function isObjectLike(value: unknown): value is Record<string, any> {
  return typeof value === 'object' && value !== null;
}

function extractProjectPayload(projectResponse: any): Record<string, any> {
  const candidates = [projectResponse?.data?.data, projectResponse?.data, projectResponse];

  for (const candidate of candidates) {
    if (!isObjectLike(candidate)) {
      continue;
    }

    if (
      'name' in candidate ||
      'status' in candidate ||
      'latest_execution_id' in candidate ||
      'id' in candidate
    ) {
      return candidate;
    }
  }

  return {};
}

function normalizeProjectName(projectId: string | undefined, rawName: unknown): string {
  const projectName = typeof rawName === 'string' ? rawName.trim() : '';
  if (projectName && !/^\d+$/.test(projectName)) {
    return projectName;
  }

  if (projectId) {
    return `项目${projectId}`;
  }

  return '未命名项目';
}

export function buildSettlementBootstrapState(
  projectId: string | undefined,
  projectResponse: any
): SettlementBootstrapState {
  const projectPayload = extractProjectPayload(projectResponse);
  const projectStatus =
    typeof projectPayload.status === 'string' ? projectPayload.status.trim() : '';
  const latestExecutionId =
    projectPayload.latest_execution_id == null
      ? ''
      : String(projectPayload.latest_execution_id).trim();

  return {
    projectName: normalizeProjectName(projectId, projectPayload.name),
    projectStatus,
    latestExecutionId,
    shouldUseSummaryRefresh: projectStatus === 'running' && latestExecutionId !== '',
    shouldHydrateStructuredResults: latestExecutionId !== '',
  };
}

export function createSettlementHydrationScope(
  projectId: string | undefined,
  executionId: string,
  version: number
) {
  return `${projectId || ''}:${executionId}:${version}`;
}

export function isSettlementHydrationScopeActive(
  activeScope: string,
  hydrationScope: string
) {
  return activeScope !== '' && activeScope === hydrationScope;
}

export function getSettlementHydrationDataTypes(
  summaryCounts: SettlementSummaryCounts | undefined,
  availableDataTypes: readonly string[]
) {
  if (!summaryCounts) {
    return [...availableDataTypes];
  }

  return availableDataTypes.filter(
    (dataType) => Number(summaryCounts[dataType] || 0) > 0
  );
}
