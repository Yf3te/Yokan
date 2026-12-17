export interface SubdomainResultRecord {
  domains?: string[];
  results?: Record<string, string[]>;
  total?: number;
  duration?: string;
}

export interface SubdomainQueryTableRow {
  key: string;
  subdomain: string;
  parent: string;
}

export function getSubdomainQueryDomainList(
  result?: SubdomainResultRecord | null,
): string[] {
  const declaredDomains = Array.isArray(result?.domains) ? result?.domains : [];
  const resultDomains = Object.keys(result?.results || {});
  const seen = new Set<string>();
  const merged: string[] = [];

  for (const domain of [...declaredDomains, ...resultDomains]) {
    const normalizedDomain = String(domain || '').trim();
    if (!normalizedDomain || seen.has(normalizedDomain)) {
      continue;
    }
    seen.add(normalizedDomain);
    merged.push(normalizedDomain);
  }

  return merged;
}

export function buildSubdomainQueryTableData(
  result?: SubdomainResultRecord | null,
  filterDomain?: string | null,
): SubdomainQueryTableRow[] {
  const results = result?.results || {};

  return Object.entries(results)
    .filter(([parent]) => !filterDomain || parent === filterDomain)
    .flatMap(([parent, subs]) =>
      (subs || []).map((subdomain, index) => ({
        key: `${parent}-${index}`,
        subdomain,
        parent,
      }))
    );
}

export function getSubdomainQuerySummary(
  result?: SubdomainResultRecord | null,
  filterDomain?: string | null,
) {
  const domainList = getSubdomainQueryDomainList(result);
  const tableData = buildSubdomainQueryTableData(result, filterDomain);

  return {
    domainList,
    tableData,
    rootCount: domainList.length,
    displayedCount: tableData.length,
  };
}
