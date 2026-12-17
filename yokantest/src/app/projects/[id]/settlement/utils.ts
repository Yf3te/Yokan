import type {
  AssetLineageViewData,
  SettlementDataPool,
  SettlementLegacyViewKey,
  SettlementViewKey,
} from './types';

export const ACTIVE_SETTLEMENT_VIEWS: SettlementViewKey[] = [
  'overview',
  'asset_lineage',
  'fingerprint_result',
  'vulnerability_result',
  'file_leak_result',
  'brute_force_result',
  'url_derived',
];

export const LEGACY_SETTLEMENT_VIEWS: SettlementLegacyViewKey[] = [
  'alive_url_result',
  'dns_mapping',
  'asset_inventory',
];

export const stripAnsiUnderline = (text: string): string => {
  return text
    .replace(/\x1b\[4m/g, '')
    .replace(/\x1b\[24m/g, '')
    .replace(/\x1b\[4;/g, '\x1b[')
    .replace(/;4m/g, 'm')
    .replace(/;4;/g, ';');
};

const extractPathFromUrl = (link?: string) => {
  if (!link) return '';
  try {
    const parsed = new URL(link);
    return `${parsed.pathname || '/'}${parsed.search || ''}`;
  } catch {
    return '';
  }
};

const extractOrigin = (link?: string) => {
  if (!link) return '';
  try {
    const parsed = new URL(link);
    return `${parsed.protocol}//${parsed.host}`;
  } catch {
    return '';
  }
};

const stripNoiseDecorations = (text: string) =>
  text
    .replace(/\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])/g, '')
    .replace(/[\u200B-\u200D\uFEFF]/g, '')
    .trim();

const FILE_LEAK_LOG_NOISE_RE =
  /^(?:[=═]{3,}|[📊🔧🧹🚫🎯✅🔍⚠️❌]\s*|(?:\[\d+\/\d+\]\s*)?(?:智能文件泄露扫描工具|批量扫描模式|扫描模式|最大深度|并发数|线程数|单个请求超时|验证文件|过滤后缀|过滤状态码|扫描目标|开始扫描目标|扫描完成|共扫描|总结果=|未提供扫描目标URL))/u;

const isLikelyFileLeakPath = (value?: string) => {
  const text = stripNoiseDecorations(value || '');
  if (!text || FILE_LEAK_LOG_NOISE_RE.test(text)) return false;
  if (/^https?:\/\//i.test(text)) return false;
  if (/\s/.test(text)) return false;
  if (text === '/' || text === '.' || text === './') return false;
  if (text.startsWith('/')) return text.length > 1;
  if (text.startsWith('./')) return text.length > 2;
  if (text.startsWith('.')) return /^\.?[A-Za-z0-9_-]+(?:[/.]|$)/.test(text);
  if (text.includes('/')) return true;
  return /\.[A-Za-z0-9]{1,12}(?:$|[?#])/i.test(text);
};

const pickFirstCleanValue = (...values: any[]) => {
  for (const value of values) {
    const text = stripNoiseDecorations(String(value || ''));
    if (text && !FILE_LEAK_LOG_NOISE_RE.test(text)) {
      return text;
    }
  }
  return '';
};

const pickFirstHttpUrl = (...values: any[]) => {
  for (const value of values) {
    const text = stripNoiseDecorations(String(value || ''));
    if (!text || FILE_LEAK_LOG_NOISE_RE.test(text) || !/^https?:\/\//i.test(text)) {
      continue;
    }
    try {
      const parsed = new URL(text);
      if (parsed.hostname) return parsed.toString();
    } catch {
      // ignore invalid URL-looking text
    }
  }
  return '';
};

const pickFirstLeakPath = (...values: any[]) => {
  for (const value of values) {
    const text = stripNoiseDecorations(String(value || ''));
    if (isLikelyFileLeakPath(text)) return text;
  }
  return '';
};

const resolveFileLeakLocation = (item: any) => {
  const fullUrl = pickFirstHttpUrl(item.full_url, item.value, item.display_path, item.url);
  const origin = extractOrigin(fullUrl) || extractOrigin(item.target) || extractOrigin(item.url);
  const pathFromFullUrl = fullUrl ? extractPathFromUrl(fullUrl) : '';
  const path =
    pickFirstLeakPath(item.file_path, item.path) ||
    (pathFromFullUrl && pathFromFullUrl !== '/' ? pathFromFullUrl : '') ||
    (origin ? pickFirstLeakPath(item.value, item.display_path) : '');
  const statusCode = Number(item.status_code || item.status || 0);
  const hasOriginAndPath = Boolean(origin && path && path !== '/');
  const hasPathOnlyEvidence = Boolean(path && path !== '/' && (statusCode > 0 || item.source || item.content_size));
  const hasFullUrl = Boolean(fullUrl && extractPathFromUrl(fullUrl) && extractPathFromUrl(fullUrl) !== '/');
  const valid = hasFullUrl || hasOriginAndPath || hasPathOnlyEvidence;

  return {
    fullUrl,
    origin,
    path,
    statusCode,
    valid,
  };
};

export const getFileLeakDedupKey = (item: any): string => {
  const location = resolveFileLeakLocation(item);
  const canonicalUrl =
    location.fullUrl && extractPathFromUrl(location.fullUrl) !== '/'
      ? location.fullUrl
      : location.origin && location.path
        ? `${location.origin}${location.path}`
        : '';
  if (canonicalUrl) return canonicalUrl.toLowerCase();
  const full = pickFirstCleanValue(item.full_url, item.value, item.display_path).toLowerCase();
  if (full) return full;
  const origin = pickFirstCleanValue(item.url, item.target).toLowerCase();
  const path = pickFirstCleanValue(item.file_path, item.path).toLowerCase();
  return origin || path ? `${origin}|${path}` : JSON.stringify(item);
};

export const normalizeFileLeakEntry = (item: any) => {
  const { fullUrl, origin, path, statusCode } = resolveFileLeakLocation(item);
  const canonicalFullUrl =
    fullUrl && extractPathFromUrl(fullUrl) !== '/'
      ? fullUrl
      : origin && path
        ? `${origin}${path}`
        : '';
  const displayPath = canonicalFullUrl || path || '';
  return {
    ...item,
    url: origin || extractOrigin(item.url) || '',
    full_url: canonicalFullUrl,
    display_path: displayPath,
    file_path: path || '',
    file_type: item.file_type || '',
    source: item.source || '',
    status_code: statusCode,
    content_size: item.content_size || item.size || 0,
    is_verified: item.is_verified ?? false,
    created_at: item.created_at,
  };
};

export const isValidFileLeakEntry = (item: any) => {
  if (!item || typeof item !== 'object') return false;
  return resolveFileLeakLocation(item).valid;
};

export const normalizeFileLeakEntries = (items: any[]) =>
  (Array.isArray(items) ? items : [])
    .map((item) => normalizeFileLeakEntry(item))
    .filter(isValidFileLeakEntry);

export const formatFileSize = (size?: number | string) => {
  if (typeof size === 'string') size = Number(size);
  if (typeof size !== 'number' || Number.isNaN(size) || size <= 0) return '-';
  if (size < 1024) return `${size} B`;
  if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KB`;
  return `${(size / 1024 / 1024).toFixed(1)} MB`;
};

const formatFingerprintValue = (value: any) => {
  if (Array.isArray(value)) {
    return value
      .map((item: any) => {
        if (typeof item === 'string') return item;
        return item?.name || item?.product || item?.value || '';
      })
      .filter(Boolean)
      .join(', ');
  }
  if (typeof value === 'string') return value;
  return '';
};

export const normalizeFingerprintRecord = (item: any, idx?: number) => {
  const fingerprint = formatFingerprintValue(item.fingerprints) || item.fingerprint || item.service || '';
  const target =
    item.target ||
    item.url ||
    (item.ip && item.port ? `${item.ip}:${item.port}` : item.value) ||
    item.ip ||
    '';

  return {
    ...item,
    id: item.id || idx,
    target,
    url: item.url || '',
    ip: item.ip || '',
    port: item.port || '',
    record_type: item.url ? 'Web指纹' : item.ip || item.port || item.service ? '端口指纹' : '指纹',
    status: item.status || '',
    status_code: item.status_code || item.statusCode || '',
    title: item.title || '',
    content_length: item.size || item.content_length || item.contentLength || item.length || '',
    response_time: item.response_time || item.responseTime || '',
    fingerprint,
    service: item.server || item.service || '',
    version: item.version || '',
    confidence: item.confidence || '',
    created_at: item.created_at || '',
  };
};

export const DNS_UNLINKED_DOMAIN_LABEL = '域名待关联';

const IPV4_RE =
  /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;
const IPV6_RE = /^(?:[a-f0-9]{0,4}:){2,}[a-f0-9]{0,4}$/i;
const DOMAIN_RE =
  /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/;

const stripPort = (value: string) => {
  if (/^\[[^\]]+\]:\d+$/.test(value)) {
    return value.replace(/^\[([^\]]+)\]:\d+$/, '$1');
  }
  if (/^[^:/\s]+:\d+$/.test(value)) {
    return value.replace(/:\d+$/, '');
  }
  return value;
};

const normalizeHostCandidate = (value: any) => {
  let text = String(value || '').trim();
  if (!text) return '';

  if (/^https?:\/\//i.test(text)) {
    try {
      text = new URL(text).hostname;
    } catch {
      return '';
    }
  }

  text = stripPort(text.replace(/^\*\./, '').replace(/\.$/, '').toLowerCase());
  return text;
};

const isIPAddressCandidate = (value: any) => {
  const host = normalizeHostCandidate(value);
  return Boolean(host && (IPV4_RE.test(host) || IPV6_RE.test(host)));
};

const normalizeDomainCandidate = (value: any) => {
  const host = normalizeHostCandidate(value);
  if (!host || isIPAddressCandidate(host) || !DOMAIN_RE.test(host)) return '';
  return host;
};

const normalizeIPCandidate = (value: any) => {
  const host = normalizeHostCandidate(value);
  if (!host) return '';
  return IPV4_RE.test(host) || IPV6_RE.test(host) ? host : '';
};

export interface SettlementAssetImportItem {
  type: 'url' | 'domain' | 'port';
  value: string;
  title?: string;
}

const normalizeAssetImportText = (value: any) =>
  stripNoiseDecorations(String(value || ''))
    .replace(/^["'`]+|["'`,;，；]+$/g, '')
    .trim();

const isValidPortNumber = (value: string) => {
  const port = Number(value);
  return Number.isInteger(port) && port > 0 && port <= 65535;
};

export const buildAssetImportItemFromValue = (
  value: any,
  title?: string,
): SettlementAssetImportItem | null => {
  const text = normalizeAssetImportText(value);
  if (!text || text === '-' || text === DNS_UNLINKED_DOMAIN_LABEL || /\s/.test(text)) {
    return null;
  }

  if (/^https?:\/\//i.test(text)) {
    try {
      const parsed = new URL(text);
      if (!parsed.hostname) return null;
      return { type: 'url', value: parsed.toString(), title };
    } catch {
      return null;
    }
  }

  const hostPortMatch = text.match(/^(?:\[([^\]]+)\]|([^:/\s]+)):(\d{1,5})$/);
  if (hostPortMatch && isValidPortNumber(hostPortMatch[3])) {
    const host = normalizeHostCandidate(hostPortMatch[1] || hostPortMatch[2]);
    if (host && (IPV4_RE.test(host) || IPV6_RE.test(host) || DOMAIN_RE.test(host))) {
      return { type: 'port', value: `${host}:${hostPortMatch[3]}`, title };
    }
  }

  const ip = normalizeIPCandidate(text);
  if (ip) {
    return { type: 'port', value: ip, title };
  }

  const domain = normalizeDomainCandidate(text);
  if (domain) {
    return { type: 'domain', value: domain, title };
  }

  return null;
};

export const buildAssetImportItemsFromMetricRows = (
  metricKey: string,
  rows: Array<{
    type?: string;
    value?: string;
    target?: string;
    evidence?: string;
    raw?: any;
  }>,
): SettlementAssetImportItem[] => {
  const assets: SettlementAssetImportItem[] = [];
  const seen = new Set<string>();
  const add = (value: any, title?: string) => {
    const asset = buildAssetImportItemFromValue(value, title);
    if (!asset) return;
    const key = `${asset.type}|${asset.value}`;
    if (seen.has(key)) return;
    seen.add(key);
    assets.push(asset);
  };

  rows.forEach((row) => {
    const title = row.type || row.evidence || metricKey;
    const raw = row.raw || {};

    switch (metricKey) {
      case 'domains':
      case 'subdomains':
      case 'web':
        add(row.value, title);
        break;
      case 'dns':
        add(row.value || raw.domain, title);
        add(row.target || raw.ip, title);
        break;
      case 'ips':
      case 'ports':
        add(row.value, title);
        break;
      case 'fingerprints':
        add(row.value || raw.target || raw.url || raw.ip, title);
        break;
      case 'vulnerabilities':
        add(row.target || raw.target || raw.url || raw.host, title);
        break;
      case 'leaks':
        add(row.value || raw.full_url || raw.url || raw.target, title);
        add(row.target || raw.target || raw.url, title);
        break;
      case 'brute_force':
        add(row.target || raw.target || raw.url || raw.host || raw.ip, title);
        add(row.value, title);
        break;
      case 'tools':
        add(row.value, title);
        add(row.target, title);
        break;
      case 'priority':
        add(row.target, title);
        add(row.value, title);
        break;
      case 'assets':
      default:
        add(row.value, title);
        add(row.target, title);
        break;
    }
  });

  return assets;
};

const addUnique = (target: string[], value: string) => {
  if (value && !target.includes(value)) {
    target.push(value);
  }
};

const collectDomainCandidates = (item: any): string[] => {
  const domains: string[] = [];
  const addDomain = (value: any) => addUnique(domains, normalizeDomainCandidate(value));

  [
    item?.domain,
    item?.root_domain,
    item?.subdomain,
    item?.host,
    item?.hostname,
    item?.url,
    item?.target,
    item?.value,
    item?.result?.domain,
    item?.result?.subdomain,
    item?.result?.host,
    item?.result?.url,
    item?.result?.target,
  ].forEach(addDomain);

  [
    item?.domains,
    item?.hosts,
    item?.subdomains,
    item?.result?.domains,
    item?.result?.hosts,
    item?.result?.subdomains,
  ].forEach((values) => {
    if (Array.isArray(values)) {
      values.forEach(addDomain);
    }
  });

  return domains;
};

const collectIPCandidates = (item: any): string[] => {
  const ips: string[] = [];
  const addIP = (value: any) => addUnique(ips, normalizeIPCandidate(value));

  [
    item?.ip,
    item?.display_ip,
    item?.main_ip,
    item?.host,
    item?.target,
    item?.value,
    item?.result?.ip,
    item?.result?.display_ip,
    item?.result?.main_ip,
    item?.result?.host,
    item?.result?.target,
  ].forEach(addIP);

  [
    item?.all_ips,
    item?.unique_ips,
    item?.real_ips,
    item?.verified_ips,
    item?.cdn_ips,
    item?.result?.all_ips,
    item?.result?.unique_ips,
    item?.result?.real_ips,
    item?.result?.verified_ips,
    item?.result?.cdn_ips,
  ].forEach((values) => {
    if (Array.isArray(values)) {
      values.forEach(addIP);
    }
  });

  return ips;
};

export const getIPAssetData = (allDataPools: SettlementDataPool) => {
  const ipToDomains = buildIPToDomainMap(allDataPools);
  const rowsByIP = new Map<string, any>();

  (allDataPools.ip || []).forEach((item: any) => {
    const ips = collectIPCandidates(item);
    if (ips.length === 0) return;

    ips.forEach((ip) => {
      const domains: string[] = [];
      collectDomainCandidates(item).forEach((domain) => addUnique(domains, domain));
      (ipToDomains.get(ip) || []).forEach((domain) => addUnique(domains, domain));

      const existing = rowsByIP.get(ip);
      if (existing) {
        domains.forEach((domain) => addUnique(existing.domains, domain));
        existing.domain = existing.domain || domains[0] || '';
        existing.all_domains = existing.domains;
        existing.raw_items = [...(existing.raw_items || []), item];
        return;
      }

      rowsByIP.set(ip, {
        ...item,
        ip,
        display_ip: ip,
        value: ip,
        domain: domains[0] || '',
        domains,
        all_domains: domains,
        all_ips: [ip],
        raw_items: [item],
      });
    });
  });

  return Array.from(rowsByIP.values());
};

const isDNSResolutionItem = (item: any) => {
  const text = [
    item?.type,
    item?.tool,
    item?.tool_name,
    item?.node_name,
    item?.source,
    item?.sourceDetail,
  ]
    .map((value) => String(value || ''))
    .join(' ');
  return /dns|域名解析|DNS解析/i.test(text);
};

const buildIPToDomainMap = (allDataPools: SettlementDataPool) => {
  const map = new Map<string, string[]>();
  const add = (ip: string, domain: string) => {
    if (!ip || !domain) return;
    const existing = map.get(ip) || [];
    addUnique(existing, domain);
    map.set(ip, existing);
  };

  [
    'dns_result',
    'ip',
    'subdomain_result',
    'alive_url',
    'url',
    'fingerprint_result',
    'port_scan_result',
  ].forEach((dataType) => {
    (allDataPools[dataType] || []).forEach((item: any) => {
      const ips = collectIPCandidates(item);
      const domains = collectDomainCandidates(item);
      ips.forEach((ip) => domains.forEach((domain) => add(ip, domain)));
    });
  });

  return map;
};

export const getDNSMappingData = (allDataPools: SettlementDataPool) => {
  const ipToDomains = buildIPToDomainMap(allDataPools);
  const seen = new Set<string>();
  const rows: any[] = [];
  const sourceItems = [
    ...(allDataPools.dns_result || []).map((item: any) => ({ ...item, __dnsSourceType: 'dns_result' })),
    ...(allDataPools.ip || []).map((item: any) => ({ ...item, __dnsSourceType: 'ip' })),
  ];

  sourceItems.forEach((item: any) => {
    const ips = collectIPCandidates(item);
    if (ips.length === 0) return;

    let domains = collectDomainCandidates(item);
    ips.forEach((ip) => {
      (ipToDomains.get(ip) || []).forEach((domain) => addUnique(domains, domain));
    });

    if (domains.length === 0) {
      if (!isDNSResolutionItem(item) && item.__dnsSourceType !== 'dns_result') {
        return;
      }
      domains = [DNS_UNLINKED_DOMAIN_LABEL];
    }

    domains.forEach((domain) => {
      ips.forEach((ip) => {
        const key = `${domain}|${ip}`;
        if (seen.has(key)) return;
        seen.add(key);
        rows.push({
          ...item,
          domain,
          ip,
          all_ips: ips,
          domain_missing: domain === DNS_UNLINKED_DOMAIN_LABEL,
        });
      });
    });
  });

  return rows;
};

export const getIncompleteDNSMappingData = (allDataPools: SettlementDataPool) => {
  return (allDataPools.ip || []).flatMap((item: any) => {
    const domains = collectDomainCandidates(item);
    const ips = collectIPCandidates(item);

    if (domains.length === 0 || ips.length > 0) {
      return [];
    }

    return domains.map((domain) => ({
      ...item,
      domain,
      ip: '',
      all_ips: [],
      error: String(item.error || '').trim(),
    }));
  });
};

const BRUTE_FORCE_LOG_NOISE_RE =
  /^(?:[=═]{3,}|🔑\s*密码爆破结果|密码爆破结果|目标数量[:：]|服务列表[:：]|存活目标[:：]|成功爆破[:：]\s*0\b|爆破结果[:：]?$|未发现可爆破的服务|跳过密码爆破|错误[:：]|ℹ️)/u;
const BRUTE_FORCE_CREDENTIAL_LINE_RE = /\[[^\]]+\]\s+\S+:\S+/;

const pickBruteText = (...values: any[]) => {
  for (const value of values) {
    const text = String(value || '').trim();
    if (text) return text;
  }
  return '';
};

export const isValidBruteForceResult = (item: any) => {
  if (!item || typeof item !== 'object') return false;

  const text = pickBruteText(
    item.value,
    item.output,
    item.message,
    item.evidence,
    item.raw,
  );
  if (text && BRUTE_FORCE_LOG_NOISE_RE.test(stripNoiseDecorations(text))) {
    return false;
  }

  const username = pickBruteText(item.username, item.user, item.account, item.login);
  const password = pickBruteText(item.password, item.pass, item.secret);
  const credential = pickBruteText(item.credential, item.credentials);
  const target = pickBruteText(item.target, item.url, item.host, item.ip, item.value);
  const status = pickBruteText(item.status, item.result).toLowerCase();
  const successful =
    item.success === true ||
    item.cracked === true ||
    status.includes('success') ||
    status.includes('成功') ||
    status.includes('cracked');

  if (target && username && password) return true;
  if (target && credential && successful) return true;
  if (target && BRUTE_FORCE_CREDENTIAL_LINE_RE.test(text)) return true;
  if (successful && (username || credential) && (password || credential)) return true;

  return false;
};

export const normalizeBruteForceResults = (items: any[]) =>
  (Array.isArray(items) ? items : []).filter(isValidBruteForceResult);

export const getBruteForceDedupKey = (item: any) => {
  const keyParts = [
    pickBruteText(item?.target, item?.url, item?.host, item?.ip, item?.value),
    pickBruteText(item?.port),
    pickBruteText(item?.service, item?.protocol),
    pickBruteText(item?.username, item?.user, item?.account, item?.login),
    pickBruteText(item?.password, item?.pass, item?.secret),
    pickBruteText(item?.credential, item?.credentials),
  ].filter(Boolean);

  return keyParts.length > 0 ? keyParts.join('|') : JSON.stringify(item);
};

export const getDataTypeForView = (view: SettlementViewKey | SettlementLegacyViewKey | string): string => {
  const viewToDataType: Record<string, string> = {
    overview: 'overview',
    asset_lineage: 'asset_lineage',
    vulnerability_result: 'vulnerability_result',
    fingerprint_result: 'fingerprint_result',
    file_leak_result: 'file_leak_result',
    brute_force_result: 'brute_force_result',
    url_derived: 'url_derived',
    alive_url_result: 'alive_url',
    asset_inventory: 'asset_inventory',
    dns_mapping: 'dns_mapping',
  };

  return viewToDataType[view] || view;
};

export const getSettlementHydrationDataTypesForView = (
  view: SettlementViewKey | SettlementLegacyViewKey
): string[] => {
  switch (view) {
    case 'overview':
      return [];
    case 'asset_lineage':
    case 'asset_inventory':
    case 'dns_mapping':
      return ['initial_input', 'domain', 'subdomain_result', 'dns_result', 'ip', 'port_scan_result', 'url', 'alive_url'];
    case 'fingerprint_result':
      return ['fingerprint_result'];
    case 'vulnerability_result':
      return ['vulnerability_result'];
    case 'file_leak_result':
      return ['file_leak_result'];
    case 'brute_force_result':
      return ['brute_force_result'];
    case 'url_derived':
      return ['url_derived', 'url_derived_result'];
    case 'alive_url_result':
      return ['alive_url'];
    default:
      return [getDataTypeForView(view)];
  }
};

export const hasAssetLineageContent = (assetLineage: AssetLineageViewData): boolean =>
  assetLineage.rows.length > 0 ||
  assetLineage.clusters.length > 0 ||
  assetLineage.stageCards.some((stage) => stage.count > 0);

export const getAssetLineageDisplayCount = (assetLineage: AssetLineageViewData): number =>
  assetLineage.rows.length > 0
    ? assetLineage.rows.length
    : assetLineage.clusters.length > 0
      ? assetLineage.clusters.length
      : assetLineage.stageCards.filter((stage) => stage.count > 0).length;

export const vulnerabilityHasProof = (record: any) =>
  Boolean(
    record?.request ||
      record?.metadata?.http_request ||
      record?.response ||
      record?.metadata?.http_response
  );

export const colorizeTerminalLines = (text: string) => {
  if (!text) return [];

  return text.split('\n').map((line) => {
    let color = '#c9d1d9';
    let fontWeight: 'normal' | 'bold' = 'normal';

    if (/error|fail|fatal|exception|denied|refused|critical|panic/i.test(line)) {
      color = '#f85149';
      fontWeight = 'bold';
    } else if (/warn|warning|caution|notice/i.test(line)) {
      color = '#d29922';
    } else if (/success|ok|done|complete|found|passed|finished|\[✓\]|\[√\]|\[+\]/i.test(line)) {
      color = '#3fb950';
    } else if (/https?:\/\/[^\s]+/i.test(line)) {
      color = '#00d4ff';
    } else if (/\b\d{1,3}(?:\.\d{1,3}){3}\b/.test(line)) {
      color = '#a371f7';
    } else if (/:\d{2,5}\b|port\s*[:=]?\s*\d+/i.test(line)) {
      color = '#f0883e';
    } else if (/^[\$#>]|^\[.*\]|^\d{4}[-/]\d{2}[-/]\d{2}/i.test(line.trim())) {
      color = '#00ff41';
      fontWeight = 'bold';
    } else if (/^[-=_]{3,}$/.test(line.trim())) {
      color = '#484f58';
    } else if (/\[info\]|\[i\]|info:/i.test(line)) {
      color = '#58a6ff';
    } else if (/\[debug\]|debug:/i.test(line)) {
      color = '#8b949e';
    }

    return {
      line,
      color,
      fontWeight,
    };
  });
};

export const exportSettlementCSV = (dataType: SettlementViewKey, data: any[]) => {
  if (!data || data.length === 0) return;

  let csvContent = '';
  const filename = `${dataType}_${Date.now()}.csv`;

  switch (dataType) {
    case 'asset_lineage':
      csvContent = [
        '主域名,子域名/关联资产,IP,端口,URL,测活状态',
        ...data.map((item) =>
          [
            `"${String(item.root_domain || '').replace(/"/g, '""')}"`,
            `"${String(item.asset_node || '').replace(/"/g, '""')}"`,
            `"${String(item.ip || '').replace(/"/g, '""')}"`,
            `"${String(item.port || '').replace(/"/g, '""')}"`,
            `"${String(item.url || '').replace(/"/g, '""')}"`,
            `"${String(item.alive_status || '').replace(/"/g, '""')}"`,
          ].join(',')
        ),
      ].join('\n');
      break;
    case 'vulnerability_result':
      csvContent = [
        '目标,漏洞名称,严重程度,CVSS评分,描述,发现时间',
        ...data.map((item) =>
          [
            `"${String(item.target || item.url || '').replace(/"/g, '""')}"`,
            `"${String(item.vulnerability_name || item.name || '').replace(/"/g, '""')}"`,
            `"${String(item.severity || '').replace(/"/g, '""')}"`,
            item.cvss_score || '',
            `"${String(item.description || '').replace(/"/g, '""')}"`,
            `"${String(item.created_at || '').replace(/"/g, '""')}"`,
          ].join(',')
        ),
      ].join('\n');
      break;
    case 'fingerprint_result': {
      const fingerprintRows = data.map((item, idx) => normalizeFingerprintRecord(item, idx));
      csvContent = [
        '目标,类型,URL,IP,端口,状态,状态码,响应长度,响应时间,Title,指纹结果,服务,版本,置信度,发现时间',
        ...fingerprintRows.map((item) =>
          [
            `"${String(item.target || '').replace(/"/g, '""')}"`,
            `"${String(item.record_type || '').replace(/"/g, '""')}"`,
            `"${String(item.url || '').replace(/"/g, '""')}"`,
            `"${String(item.ip || '').replace(/"/g, '""')}"`,
            `"${String(item.port || '').replace(/"/g, '""')}"`,
            `"${String(item.status || '').replace(/"/g, '""')}"`,
            `"${String(item.status_code || '').replace(/"/g, '""')}"`,
            `"${String(item.content_length || '').replace(/"/g, '""')}"`,
            `"${String(item.response_time || '').replace(/"/g, '""')}"`,
            `"${String(item.title || '').replace(/"/g, '""')}"`,
            `"${String(item.fingerprint || '').replace(/"/g, '""')}"`,
            `"${String(item.service || '').replace(/"/g, '""')}"`,
            `"${String(item.version || '').replace(/"/g, '""')}"`,
            `"${String(item.confidence || '').replace(/"/g, '""')}"`,
            `"${String(item.created_at || '').replace(/"/g, '""')}"`,
          ].join(',')
        ),
      ].join('\n');
      break;
    }
    case 'file_leak_result':
      csvContent = [
        '完整URL,路径,来源,状态码,大小,AI注释,分类,风险等级',
        ...data.map((item) =>
          [
            `"${String(item.full_url || item.url || '').replace(/"/g, '""')}"`,
            `"${String(item.file_path || item.path || '').replace(/"/g, '""')}"`,
            `"${String(item.source || '').replace(/"/g, '""')}"`,
            item.status_code || '',
            item.content_size || item.size || '',
            `"${String(item.ai_comment || '').replace(/"/g, '""')}"`,
            `"${String(item.path_category || item.category || '').replace(/"/g, '""')}"`,
            `"${String(item.ai_risk_level || item.risk_level || '').replace(/"/g, '""')}"`,
          ].join(',')
        ),
      ].join('\n');
      break;
    case 'brute_force_result':
      csvContent = [
        'IP,端口,服务,用户名,密码,Banner,命令执行,时间',
        ...data.map((item) =>
          [
            `"${String(item.ip || '').replace(/"/g, '""')}"`,
            `"${String(item.port || '').replace(/"/g, '""')}"`,
            `"${String(item.service || '').replace(/"/g, '""')}"`,
            `"${String(item.username || '').replace(/"/g, '""')}"`,
            `"${String(item.password || '').replace(/"/g, '""')}"`,
            `"${String(item.banner || '').replace(/"/g, '""')}"`,
            `"${String(item.cmd_exec || '').replace(/"/g, '""')}"`,
            `"${String(item.timestamp || '').replace(/"/g, '""')}"`,
          ].join(',')
        ),
      ].join('\n');
      break;
    case 'url_derived':
      csvContent = [
        '工具,命令,输出,执行时间',
        ...data.map((item) =>
          [
            `"${String(item.tool || item.source || '').replace(/"/g, '""')}"`,
            `"${String(item.command || item.cmd || '').replace(/"/g, '""')}"`,
            `"${String(item.output || item.value || '').replace(/"/g, '""').substring(0, 500)}"`,
            `"${String(item.execution_time || item.duration || '').replace(/"/g, '""')}"`,
          ].join(',')
        ),
      ].join('\n');
      break;
  }

  const blob = new Blob([`\ufeff${csvContent}`], { type: 'text/csv;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  URL.revokeObjectURL(url);
};
