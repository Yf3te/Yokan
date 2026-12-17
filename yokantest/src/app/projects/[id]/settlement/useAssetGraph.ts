import { useMemo } from 'react';

type DataPoolMap = Record<string, any[]>;

export interface AssetGraphNode {
  key: string;
  assetType: string;
  assetTypeLabel: string;
  value: string;
  relation: string;
  source: string;
  depth: number;
  childCount: number;
  children?: AssetGraphNode[];
}

export interface AssetGraphStats {
  rootCount: number;
  nodeCount: number;
  orphanCount: number;
  exactMatchCount: number;
  inferredMatchCount: number;
}

export interface AssetGraphResult {
  treeData: AssetGraphNode[];
  exportRows: Array<Record<string, string | number>>;
  stats: AssetGraphStats;
}

type MutableGraphNode = Omit<AssetGraphNode, 'children' | 'childCount'> & {
  children: MutableGraphNode[];
};

type DnsRecord = {
  key: string;
  domain: string;
  ip: string;
  summary: string;
};

type PortRecord = {
  key: string;
  ip: string;
  port: string;
  summary: string;
};

type UrlRecord = {
  key: string;
  url: string;
  host: string;
  origin: string;
  port: string;
  summary: string;
};

type AliveRecord = {
  key: string;
  url: string;
  host: string;
  origin: string;
  statusCode: string;
  summary: string;
};

type VulnerabilityRecord = {
  key: string;
  target: string;
  host: string;
  origin: string;
  name: string;
  severity: string;
  summary: string;
};

type FingerprintRecord = {
  key: string;
  target: string;
  host: string;
  origin: string;
  ipPort: string;
  summary: string;
};

type FileLeakRecord = {
  key: string;
  url: string;
  host: string;
  origin: string;
  summary: string;
};

type BruteForceRecord = {
  key: string;
  ipPort: string;
  summary: string;
};

const TYPE_LABELS: Record<string, string> = {
  input: '输入',
  domain: '主域名',
  subdomain: '子域名',
  dns: 'DNS / IP',
  port: '端口',
  url: 'URL',
  alive: '测活',
  fingerprint: '指纹',
  vulnerability: '漏洞',
  file_leak: '文件泄露',
  brute_force: '爆破',
  orphan_group: '孤立分组',
};

const IP_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;

const normalizeText = (value: unknown): string => String(value || '').trim();

const isIP = (value: string): boolean => IP_RE.test(value.trim());

const safeParseUrl = (value: string) => {
  try {
    const parsed = new URL(value);
    return {
      url: `${parsed.protocol}//${parsed.host}${parsed.pathname || '/'}${parsed.search || ''}`,
      host: parsed.hostname.toLowerCase(),
      origin: parsed.origin.toLowerCase(),
      port: parsed.port || (parsed.protocol === 'https:' ? '443' : parsed.protocol === 'http:' ? '80' : ''),
    };
  } catch {
    return null;
  }
};

const normalizeHost = (value: unknown): string => {
  const text = normalizeText(value);
  if (!text) return '';
  const parsed = safeParseUrl(text);
  if (parsed) return parsed.host;
  return text.toLowerCase().replace(/^\*\./, '').replace(/\/$/, '');
};

const normalizeUrl = (value: unknown): string => {
  const text = normalizeText(value);
  if (!text) return '';
  const parsed = safeParseUrl(text);
  return parsed ? parsed.url : text;
};

const domainMatches = (child: string, parent: string): boolean => {
  if (!child || !parent) return false;
  return child === parent || child.endsWith(`.${parent}`);
};

const pickRepresentativeValue = (item: any): string => {
  return normalizeText(
    item?.value ||
      item?.domain ||
      item?.subdomain ||
      item?.url ||
      item?.full_url ||
      item?.target ||
      item?.host ||
      item?.ip ||
      ''
  );
};

const dedupe = <T,>(items: T[], getKey: (item: T) => string): T[] => {
  const seen = new Set<string>();
  const next: T[] = [];
  items.forEach((item) => {
    const key = getKey(item);
    if (!key || seen.has(key)) return;
    seen.add(key);
    next.push(item);
  });
  return next;
};

const pushIndex = <T,>(map: Map<string, T[]>, key: string, value: T) => {
  if (!key) return;
  const current = map.get(key) || [];
  current.push(value);
  map.set(key, current);
};

const makeNode = (
  assetType: string,
  value: string,
  relation: string,
  source: string,
  depth: number,
  keySuffix = ''
): MutableGraphNode => ({
  key: `${assetType}:${value}${keySuffix}`,
  assetType,
  assetTypeLabel: TYPE_LABELS[assetType] || assetType,
  value,
  relation,
  source,
  depth,
  children: [],
});

const appendChild = (parent: MutableGraphNode, child: MutableGraphNode) => {
  if (parent.children.some((item) => item.key === child.key)) return;
  parent.children.push(child);
};

const finalizeTree = (nodes: MutableGraphNode[]): AssetGraphNode[] =>
  nodes.map((node) => {
    const children = finalizeTree(node.children);
    return {
      key: node.key,
      assetType: node.assetType,
      assetTypeLabel: node.assetTypeLabel,
      value: node.value,
      relation: node.relation,
      source: node.source,
      depth: node.depth,
      childCount: children.length,
      ...(children.length > 0 ? { children } : {}),
    };
  });

const flattenTree = (nodes: AssetGraphNode[]): Array<Record<string, string | number>> => {
  const rows: Array<Record<string, string | number>> = [];

  const walk = (items: AssetGraphNode[]) => {
    items.forEach((node) => {
      rows.push({
        depth: node.depth,
        asset_type: node.assetTypeLabel,
        value: node.value,
        relation: node.relation,
        source: node.source,
        child_count: node.childCount,
      });
      if (node.children?.length) {
        walk(node.children);
      }
    });
  };

  walk(nodes);
  return rows;
};

const buildAssetGraph = (allDataPools: DataPoolMap): AssetGraphResult => {
  const inputs = dedupe(
    (allDataPools.initial_input || [])
      .map((item) => pickRepresentativeValue(item))
      .filter(Boolean),
    (item) => item.toLowerCase()
  );

  const domains = dedupe(
    (allDataPools.domain || [])
      .map((item) => normalizeHost(item.domain || item.value || item.subdomain))
      .filter(Boolean),
    (item) => item
  );

  const subdomains = dedupe(
    (allDataPools.subdomain_result || [])
      .map((item) => normalizeHost(item.subdomain || item.domain || item.value))
      .filter(Boolean),
    (item) => item
  );

  const dnsRecords = dedupe(
    (allDataPools.ip || [])
      .map((item): DnsRecord | null => {
        const domain = normalizeHost(item.domain);
        const ip = normalizeText(item.ip);
        if (!domain || !ip) return null;
        const cdnLabel = item.is_cdn ? `CDN:${normalizeText(item.cdn_vendor || 'unknown')}` : '直连';
        return {
          key: `${domain}|${ip}`,
          domain,
          ip,
          summary: `${cdnLabel}${item.all_ips ? ` | ${(Array.isArray(item.all_ips) ? item.all_ips.join(', ') : item.all_ips)}` : ''}`,
        };
      })
      .filter(Boolean) as DnsRecord[],
    (item) => item.key
  );

  const portRecords = dedupe(
    (allDataPools.port_scan_result || [])
      .map((item): PortRecord | null => {
        const ip = normalizeText(item.ip);
        const port = normalizeText(item.port);
        if (!ip || !port) return null;
        return {
          key: `${ip}:${port}`,
          ip,
          port,
          summary: normalizeText(item.service || item.protocol || item.banner || '开放端口'),
        };
      })
      .filter(Boolean) as PortRecord[],
    (item) => item.key
  );

  const urlRecords = dedupe(
    (allDataPools.url || [])
      .map((item): UrlRecord | null => {
        const normalized = safeParseUrl(normalizeText(item.url || item.value));
        if (!normalized) return null;
        return {
          key: normalized.url,
          url: normalized.url,
          host: normalized.host,
          origin: normalized.origin,
          port: normalized.port,
          summary: normalizeText(item.source || item.tool || 'URL构造'),
        };
      })
      .filter(Boolean) as UrlRecord[],
    (item) => item.key
  );

  const aliveRecords = dedupe(
    (allDataPools.alive_url || [])
      .map((item): AliveRecord | null => {
        const normalized = safeParseUrl(normalizeText(item.url || item.value));
        if (!normalized) return null;
        return {
          key: normalized.url,
          url: normalized.url,
          host: normalized.host,
          origin: normalized.origin,
          statusCode: normalizeText(item.status_code || item.statusCode),
          summary: `${normalizeText(item.status_code || item.statusCode || '0')} | ${normalizeText(item.title || '-')}`,
        };
      })
      .filter(Boolean) as AliveRecord[],
    (item) => item.key
  );

  const vulnerabilityRecords = dedupe(
    (allDataPools.vulnerability_result || [])
      .map((item): VulnerabilityRecord | null => {
        const target = normalizeText(item.target || item.url || item.host);
        if (!target) return null;
        const parsed = safeParseUrl(target);
        const host = parsed?.host || normalizeHost(item.host || item.target || item.url);
        const origin = parsed?.origin || host;
        const name = normalizeText(item.vulnerability_name || item.name || '漏洞');
        const severity = normalizeText(item.severity || 'unknown').toLowerCase();
        return {
          key: `${target}|${name}`,
          target,
          host,
          origin,
          name,
          severity,
          summary: `${severity || 'unknown'} | ${name}`,
        };
      })
      .filter(Boolean) as VulnerabilityRecord[],
    (item) => item.key
  );

  const fingerprintRecords = dedupe(
    (allDataPools.fingerprint_result || [])
      .map((item): FingerprintRecord | null => {
        const target = normalizeText(
          item.url || item.target || (item.ip && item.port ? `${item.ip}:${item.port}` : item.value)
        );
        if (!target) return null;
        const parsed = safeParseUrl(target);
        const host = parsed?.host || normalizeHost(item.host || item.url || item.target);
        const origin = parsed?.origin || host;
        const ipPort = normalizeText(item.ip && item.port ? `${item.ip}:${item.port}` : '');
        const fpText = normalizeText(item.fingerprint || item.service || item.server || item.title || '指纹');
        return {
          key: `${target}|${fpText}`,
          target,
          host,
          origin,
          ipPort,
          summary: fpText,
        };
      })
      .filter(Boolean) as FingerprintRecord[],
    (item) => item.key
  );

  const fileLeakRecords = dedupe(
    (allDataPools.file_leak_result || [])
      .map((item): FileLeakRecord | null => {
        const rawUrl = normalizeText(item.full_url || item.url || item.display_path);
        const parsed = safeParseUrl(rawUrl);
        const host = parsed?.host || normalizeHost(item.target || item.url);
        const origin = parsed?.origin || host;
        const filePath = normalizeText(item.file_path || item.path || rawUrl);
        if (!rawUrl && !filePath) return null;
        return {
          key: rawUrl || filePath,
          url: rawUrl || filePath,
          host,
          origin,
          summary: `${normalizeText(item.ai_risk_level || item.risk_level || 'unknown')} | ${filePath}`,
        };
      })
      .filter(Boolean) as FileLeakRecord[],
    (item) => item.key
  );

  const bruteForceRecords = dedupe(
    (allDataPools.brute_force_result || [])
      .map((item): BruteForceRecord | null => {
        const ip = normalizeText(item.ip);
        const port = normalizeText(item.port);
        if (!ip || !port) return null;
        return {
          key: `${ip}:${port}|${normalizeText(item.username)}|${normalizeText(item.password)}`,
          ipPort: `${ip}:${port}`,
          summary: `${normalizeText(item.service || 'service')} | ${normalizeText(item.username || 'unknown')}:${normalizeText(item.password || '')}`,
        };
      })
      .filter(Boolean) as BruteForceRecord[],
    (item) => item.key
  );

  const dnsByDomain = new Map<string, DnsRecord[]>();
  const portsByIP = new Map<string, PortRecord[]>();
  const urlsByHost = new Map<string, UrlRecord[]>();
  const aliveByUrl = new Map<string, AliveRecord[]>();
  const fingerprintByUrl = new Map<string, FingerprintRecord[]>();
  const fingerprintByHost = new Map<string, FingerprintRecord[]>();
  const fingerprintByIPPort = new Map<string, FingerprintRecord[]>();
  const vulnerabilityByUrl = new Map<string, VulnerabilityRecord[]>();
  const vulnerabilityByHost = new Map<string, VulnerabilityRecord[]>();
  const vulnerabilityByOrigin = new Map<string, VulnerabilityRecord[]>();
  const fileLeakByOrigin = new Map<string, FileLeakRecord[]>();
  const fileLeakByHost = new Map<string, FileLeakRecord[]>();
  const bruteForceByIPPort = new Map<string, BruteForceRecord[]>();

  dnsRecords.forEach((item) => pushIndex(dnsByDomain, item.domain, item));
  portRecords.forEach((item) => pushIndex(portsByIP, item.ip, item));
  urlRecords.forEach((item) => pushIndex(urlsByHost, item.host, item));
  aliveRecords.forEach((item) => pushIndex(aliveByUrl, item.url, item));
  fingerprintRecords.forEach((item) => {
    const parsed = safeParseUrl(item.target);
    if (parsed) pushIndex(fingerprintByUrl, parsed.url, item);
    if (item.host) pushIndex(fingerprintByHost, item.host, item);
    if (item.ipPort) pushIndex(fingerprintByIPPort, item.ipPort, item);
  });
  vulnerabilityRecords.forEach((item) => {
    const parsed = safeParseUrl(item.target);
    if (parsed) pushIndex(vulnerabilityByUrl, parsed.url, item);
    if (item.host) pushIndex(vulnerabilityByHost, item.host, item);
    if (item.origin) pushIndex(vulnerabilityByOrigin, item.origin, item);
  });
  fileLeakRecords.forEach((item) => {
    if (item.origin) pushIndex(fileLeakByOrigin, item.origin, item);
    if (item.host) pushIndex(fileLeakByHost, item.host, item);
  });
  bruteForceRecords.forEach((item) => pushIndex(bruteForceByIPPort, item.ipPort, item));

  const attachedDomains = new Set<string>();
  const attachedSubdomains = new Set<string>();
  const attachedDns = new Set<string>();
  const attachedPorts = new Set<string>();
  const attachedUrls = new Set<string>();
  const attachedAlive = new Set<string>();
  const attachedFingerprints = new Set<string>();
  const attachedVulnerabilities = new Set<string>();
  const attachedFileLeaks = new Set<string>();
  const attachedBruteForce = new Set<string>();

  let exactMatchCount = 0;
  let inferredMatchCount = 0;

  const attachFingerprintLeaves = (parent: MutableGraphNode, candidates: FingerprintRecord[], relation: string) => {
    candidates.forEach((item) => {
      if (attachedFingerprints.has(item.key)) return;
      attachedFingerprints.add(item.key);
      appendChild(parent, makeNode('fingerprint', item.summary, relation, item.target || item.host || '-', parent.depth + 1, `:${item.key}`));
    });
  };

  const attachVulnerabilityLeaves = (parent: MutableGraphNode, candidates: VulnerabilityRecord[], relation: string) => {
    candidates.forEach((item) => {
      if (attachedVulnerabilities.has(item.key)) return;
      attachedVulnerabilities.add(item.key);
      appendChild(parent, makeNode('vulnerability', item.name, relation, item.summary, parent.depth + 1, `:${item.key}`));
    });
  };

  const attachFileLeakLeaves = (parent: MutableGraphNode, candidates: FileLeakRecord[], relation: string) => {
    candidates.forEach((item) => {
      if (attachedFileLeaks.has(item.key)) return;
      attachedFileLeaks.add(item.key);
      appendChild(parent, makeNode('file_leak', item.url, relation, item.summary, parent.depth + 1, `:${item.key}`));
    });
  };

  const attachUrlBranch = (parent: MutableGraphNode, urlItem: UrlRecord, relation: string) => {
    if (attachedUrls.has(urlItem.key)) return;
    attachedUrls.add(urlItem.key);

    const urlNode = makeNode('url', urlItem.url, relation, urlItem.summary, parent.depth + 1, `:${urlItem.key}`);
    appendChild(parent, urlNode);

    const aliveMatches = aliveByUrl.get(urlItem.url) || [];
    if (aliveMatches.length > 0) {
      exactMatchCount += aliveMatches.length;
      aliveMatches.forEach((aliveItem) => {
        if (attachedAlive.has(aliveItem.key)) return;
        attachedAlive.add(aliveItem.key);
        const aliveNode = makeNode(
          'alive',
          aliveItem.url,
          'URL 测活',
          aliveItem.summary,
          urlNode.depth + 1,
          `:${aliveItem.key}`
        );
        appendChild(urlNode, aliveNode);
      });
    }

    const urlFingerprintMatches = dedupe(
      [...(fingerprintByUrl.get(urlItem.url) || []), ...(fingerprintByHost.get(urlItem.host) || [])],
      (item) => item.key
    );
    if (urlFingerprintMatches.length > 0) {
      exactMatchCount += (fingerprintByUrl.get(urlItem.url) || []).length;
      inferredMatchCount += Math.max(0, urlFingerprintMatches.length - (fingerprintByUrl.get(urlItem.url) || []).length);
      attachFingerprintLeaves(urlNode, urlFingerprintMatches, 'URL / Host 命中');
    }

    const urlVulnerabilityMatches = dedupe(
      [
        ...(vulnerabilityByUrl.get(urlItem.url) || []),
        ...(vulnerabilityByOrigin.get(urlItem.origin) || []),
        ...(vulnerabilityByHost.get(urlItem.host) || []),
      ],
      (item) => item.key
    );
    if (urlVulnerabilityMatches.length > 0) {
      exactMatchCount += (vulnerabilityByUrl.get(urlItem.url) || []).length;
      inferredMatchCount += Math.max(0, urlVulnerabilityMatches.length - (vulnerabilityByUrl.get(urlItem.url) || []).length);
      attachVulnerabilityLeaves(urlNode, urlVulnerabilityMatches, 'URL / Origin 命中');
    }

    const leakMatches = dedupe(
      [...(fileLeakByOrigin.get(urlItem.origin) || []), ...(fileLeakByHost.get(urlItem.host) || [])],
      (item) => item.key
    );
    if (leakMatches.length > 0) {
      inferredMatchCount += leakMatches.length;
      attachFileLeakLeaves(urlNode, leakMatches, 'Origin / Host 命中');
    }
  };

  const attachPortBranch = (parent: MutableGraphNode, portItem: PortRecord, relation: string) => {
    if (attachedPorts.has(portItem.key)) return;
    attachedPorts.add(portItem.key);

    const portNode = makeNode('port', `${portItem.ip}:${portItem.port}`, relation, portItem.summary, parent.depth + 1, `:${portItem.key}`);
    appendChild(parent, portNode);

    const bruteMatches = bruteForceByIPPort.get(`${portItem.ip}:${portItem.port}`) || [];
    if (bruteMatches.length > 0) {
      exactMatchCount += bruteMatches.length;
      bruteMatches.forEach((item) => {
        if (attachedBruteForce.has(item.key)) return;
        attachedBruteForce.add(item.key);
        appendChild(portNode, makeNode('brute_force', item.ipPort, 'IP:Port 命中', item.summary, portNode.depth + 1, `:${item.key}`));
      });
    }

    const fpMatches = fingerprintByIPPort.get(`${portItem.ip}:${portItem.port}`) || [];
    if (fpMatches.length > 0) {
      exactMatchCount += fpMatches.length;
      attachFingerprintLeaves(portNode, fpMatches, 'IP:Port 命中');
    }
  };

  const attachDnsBranch = (parent: MutableGraphNode, dnsItem: DnsRecord, relation: string) => {
    if (attachedDns.has(dnsItem.key)) return;
    attachedDns.add(dnsItem.key);

    const dnsNode = makeNode('dns', `${dnsItem.domain} -> ${dnsItem.ip}`, relation, dnsItem.summary, parent.depth + 1, `:${dnsItem.key}`);
    appendChild(parent, dnsNode);

    (portsByIP.get(dnsItem.ip) || []).forEach((item) => {
      exactMatchCount += 1;
      attachPortBranch(dnsNode, item, 'DNS 解析结果');
    });
  };

  const attachHostBranch = (
    parent: MutableGraphNode,
    host: string,
    relation: string,
    synthetic = false
  ) => {
    const hostNode = makeNode('subdomain', host, relation, synthetic ? '前端推断节点' : '实际资产节点', parent.depth + 1, synthetic ? ':synthetic' : '');
    appendChild(parent, hostNode);

    if (!synthetic) {
      attachedSubdomains.add(host);
    }

    (dnsByDomain.get(host) || []).forEach((item) => {
      exactMatchCount += 1;
      attachDnsBranch(hostNode, item, '域名解析');
    });

    (urlRecords.filter((item) => item.host === host)).forEach((item) => {
      exactMatchCount += 1;
      attachUrlBranch(hostNode, item, 'URL 构造');
    });

    const hostOnlyVulnerabilities = (vulnerabilityByHost.get(host) || []).filter((item) => !attachedVulnerabilities.has(item.key));
    if (hostOnlyVulnerabilities.length > 0) {
      inferredMatchCount += hostOnlyVulnerabilities.length;
      attachVulnerabilityLeaves(hostNode, hostOnlyVulnerabilities, 'Host 命中');
    }

    const hostOnlyFingerprints = (fingerprintByHost.get(host) || []).filter((item) => !attachedFingerprints.has(item.key));
    if (hostOnlyFingerprints.length > 0) {
      inferredMatchCount += hostOnlyFingerprints.length;
      attachFingerprintLeaves(hostNode, hostOnlyFingerprints, 'Host 命中');
    }

    const hostOnlyLeaks = (fileLeakByHost.get(host) || []).filter((item) => !attachedFileLeaks.has(item.key));
    if (hostOnlyLeaks.length > 0) {
      inferredMatchCount += hostOnlyLeaks.length;
      attachFileLeakLeaves(hostNode, hostOnlyLeaks, 'Host 命中');
    }
  };

  const attachDomainBranch = (parent: MutableGraphNode, domain: string, relation: string, synthetic = false) => {
    const domainNode = makeNode('domain', domain, relation, synthetic ? '前端推断根域' : '实际主域名', parent.depth + 1, synthetic ? ':synthetic' : '');
    appendChild(parent, domainNode);

    if (!synthetic) {
      attachedDomains.add(domain);
    }

    const matchedSubdomains = subdomains.filter((item) => domainMatches(item, domain));
    if (matchedSubdomains.length === 0) {
      attachHostBranch(domainNode, domain, '根域直接产出', true);
      return;
    }

    matchedSubdomains.forEach((host) => {
      if (attachedSubdomains.has(host)) return;
      inferredMatchCount += host === domain ? 0 : 1;
      attachHostBranch(domainNode, host, host === domain ? '同域资产' : '子域扩展');
    });
  };

  const pickAnchorDomains = (seedHost: string): string[] => {
    const exact = domains.find((item) => item === seedHost && !attachedDomains.has(item));
    if (exact) return [exact];

    const candidates = domains
      .filter((item) => !attachedDomains.has(item))
      .filter((item) => domainMatches(seedHost, item) || domainMatches(item, seedHost))
      .sort((a, b) => a.length - b.length);

    if (candidates.length > 0) {
      return [candidates[0]];
    }

    return seedHost && !isIP(seedHost) ? [seedHost] : [];
  };

  const rootSeeds = dedupe(
    (inputs.length > 0 ? inputs : domains).filter(Boolean),
    (item) => item.toLowerCase()
  );

  const roots: MutableGraphNode[] = [];

  rootSeeds.forEach((seed) => {
    const root = makeNode('input', seed, '执行入口', '项目输入 / 聚合根', 0);
    const parsed = safeParseUrl(seed);
    const seedHost = parsed?.host || normalizeHost(seed);
    const seedUrl = parsed?.url || '';

    if (seedUrl) {
      attachUrlBranch(root, {
        key: seedUrl,
        url: seedUrl,
        host: seedHost,
        origin: parsed?.origin || seedHost,
        port: parsed?.port || '',
        summary: '输入 URL',
      }, '输入 URL');
    }

    if (seedHost && isIP(seedHost)) {
      const ipNode = makeNode('dns', seedHost, 'IP 输入', '直接输入 IP', root.depth + 1, ':input-ip');
      appendChild(root, ipNode);
      (portsByIP.get(seedHost) || []).forEach((item) => {
        exactMatchCount += 1;
        attachPortBranch(ipNode, item, 'IP 端口扫描');
      });
    } else {
      pickAnchorDomains(seedHost).forEach((domain) => {
        attachDomainBranch(root, domain, domain === seedHost ? '输入根域' : '输入映射根域', !domains.includes(domain));
      });
    }

    if (root.children.length > 0) {
      roots.push(root);
    }
  });

  domains.forEach((domain) => {
    if (attachedDomains.has(domain)) return;
    const root = makeNode('input', domain, '补充根域', '执行结果中发现但未出现在输入中', 0, ':discovered');
    attachDomainBranch(root, domain, '发现根域');
    if (root.children.length > 0) {
      roots.push(root);
    }
  });

  const orphanChildren: MutableGraphNode[] = [];
  const addOrphanGroup = (assetType: string, values: string[], relation: string) => {
    if (values.length === 0) return;
    const groupNode = makeNode('orphan_group', TYPE_LABELS[assetType] || assetType, relation, '未找到可验证父节点', 1, `:${assetType}`);
    values.forEach((value, index) => {
      appendChild(groupNode, makeNode(assetType, value, '等待后端 lineage', '缺少 parent_id/source_id', 2, `:${index}`));
    });
    orphanChildren.push(groupNode);
  };

  addOrphanGroup('subdomain', subdomains.filter((item) => !attachedSubdomains.has(item)), '孤立子域');
  addOrphanGroup('dns', dnsRecords.filter((item) => !attachedDns.has(item.key)).map((item) => `${item.domain} -> ${item.ip}`), '孤立 DNS');
  addOrphanGroup('port', portRecords.filter((item) => !attachedPorts.has(item.key)).map((item) => `${item.ip}:${item.port}`), '孤立端口');
  addOrphanGroup('url', urlRecords.filter((item) => !attachedUrls.has(item.key)).map((item) => item.url), '孤立 URL');
  addOrphanGroup('alive', aliveRecords.filter((item) => !attachedAlive.has(item.key)).map((item) => item.url), '孤立测活');
  addOrphanGroup('fingerprint', fingerprintRecords.filter((item) => !attachedFingerprints.has(item.key)).map((item) => item.summary), '孤立指纹');
  addOrphanGroup('vulnerability', vulnerabilityRecords.filter((item) => !attachedVulnerabilities.has(item.key)).map((item) => item.name), '孤立漏洞');
  addOrphanGroup('file_leak', fileLeakRecords.filter((item) => !attachedFileLeaks.has(item.key)).map((item) => item.url), '孤立文件泄露');
  addOrphanGroup('brute_force', bruteForceRecords.filter((item) => !attachedBruteForce.has(item.key)).map((item) => item.ipPort), '孤立爆破结果');

  if (orphanChildren.length > 0) {
    roots.push({
      ...makeNode('input', '未归档资产', '待补全 lineage', '前端只能基于输出特征推断父子关系', 0, ':orphans'),
      children: orphanChildren,
    });
  }

  const treeData = finalizeTree(roots);
  const exportRows = flattenTree(treeData);
  const nodeCount = exportRows.length;
  const orphanCount = orphanChildren.reduce((total, item) => total + item.children.length, 0);

  return {
    treeData,
    exportRows,
    stats: {
      rootCount: roots.length,
      nodeCount,
      orphanCount,
      exactMatchCount,
      inferredMatchCount,
    },
  };
};

export const useAssetGraph = (allDataPools: DataPoolMap): AssetGraphResult =>
  useMemo(() => buildAssetGraph(allDataPools), [allDataPools]);
