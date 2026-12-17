import { useMemo } from 'react';

import type {
  AssetLineageCluster,
  AssetLineageRow,
  AssetLineageStageCard,
  AssetLineageViewData,
  SettlementDataPool,
} from '../types';
import { getDNSMappingData, getIncompleteDNSMappingData } from '../utils';

export function buildAssetLineageViewData(allDataPools: SettlementDataPool): AssetLineageViewData {
  const parseUrl = (value: any) => {
    const text = String(value || '').trim();
    if (!text) return null;
    try {
      const parsed = new URL(text);
      return {
        url: `${parsed.protocol}//${parsed.host}${parsed.pathname || '/'}${parsed.search || ''}`,
        host: parsed.hostname.toLowerCase(),
        port:
          parsed.port || (parsed.protocol === 'https:' ? '443' : parsed.protocol === 'http:' ? '80' : ''),
      };
    } catch {
      return null;
    }
  };

  const normalizeHostValue = (value: any) => {
    const text = String(value || '').trim();
    if (!text) return '';
    const parsed = parseUrl(text);
    if (parsed) return parsed.host;
    return text.toLowerCase().replace(/^\*\./, '').replace(/\/$/, '');
  };

  const normalizeUrlValue = (value: any) => {
    const text = String(value || '').trim();
    if (!text) return '';
    const parsed = parseUrl(text);
    return parsed ? parsed.url : text;
  };

  const uniqueStrings = (values: string[]) => Array.from(new Set(values.filter(Boolean)));
  const domains = uniqueStrings(
    (allDataPools.domain || []).map((item: any) =>
      normalizeHostValue(item.domain || item.value || item.subdomain)
    )
  );
  const subdomains = uniqueStrings(
    (allDataPools.subdomain_result || []).map((item: any) =>
      normalizeHostValue(item.subdomain || item.domain || item.value)
    )
  );
  const dnsMappings = getDNSMappingData(allDataPools);
  const incompleteDnsMappings = getIncompleteDNSMappingData(allDataPools);
  const dnsItems = uniqueStrings(
    dnsMappings.map((item: any) => `${normalizeHostValue(item.domain)}|${String(item.ip || '').trim()}`)
  )
    .map((key) => {
      const [domain, ip] = key.split('|');
      const source = dnsMappings.find(
        (item: any) =>
          normalizeHostValue(item.domain) === domain && String(item.ip || '').trim() === ip
      );
      return {
        domain,
        ip,
        is_cdn: Boolean(source?.is_cdn),
        cdn_vendor: source?.cdn_vendor || '',
      };
    })
    .filter((item) => item.domain && item.ip);
  const incompleteDnsItems = incompleteDnsMappings
    .map((item: any) => ({
      domain: normalizeHostValue(item.domain),
      error: String(item.error || '').trim(),
    }))
    .filter((item) => item.domain && item.error);
  const portItems = uniqueStrings(
    (allDataPools.port_scan_result || []).map((item: any) => {
      const ip = String(item.ip || '').trim();
      const port = String(item.port || '').trim();
      return ip && port ? `${ip}:${port}` : '';
    })
  )
    .map((key) => {
      const [ip, port] = key.split(':');
      const source = (allDataPools.port_scan_result || []).find(
        (item: any) => String(item.ip || '').trim() === ip && String(item.port || '').trim() === port
      );
      return {
        ip,
        port,
        service: source?.service || source?.protocol || source?.banner || '',
      };
    })
    .filter((item) => item.ip && item.port);
  const urlItems = uniqueStrings(
    (allDataPools.url || []).map((item: any) => normalizeUrlValue(item.url || item.value))
  )
    .map((url) => {
      const parsed = parseUrl(url);
      const source = (allDataPools.url || []).find(
        (item: any) => normalizeUrlValue(item.url || item.value) === url
      );
      return {
        url,
        host: parsed?.host || '',
        port: parsed?.port || '',
        source: source?.source || source?.tool || 'URL构造',
      };
    })
    .filter((item) => item.url);
  const aliveItems = uniqueStrings(
    (allDataPools.alive_url || []).map((item: any) => normalizeUrlValue(item.url || item.value))
  )
    .map((url) => {
      const parsed = parseUrl(url);
      const source = (allDataPools.alive_url || []).find(
        (item: any) => normalizeUrlValue(item.url || item.value) === url
      );
      return {
        url,
        host: parsed?.host || '',
        statusCode: String(source?.status_code || source?.statusCode || '').trim(),
        title: String(source?.title || '').trim(),
      };
    })
    .filter((item) => item.url);

  const dnsByHost = new Map<string, any[]>();
  const portsByIp = new Map<string, string[]>();
  const ipToRoots = new Map<string, Set<string>>();
  const aliveByUrl = new Map<string, any>();
  const portCountByIp = new Map<string, number>();

  const findRootDomain = (host: string) => {
    if (!host) return '';
    const matches = domains
      .filter((domain) => host === domain || host.endsWith(`.${domain}`))
      .sort((a, b) => b.length - a.length);
    return matches[0] || '';
  };

  dnsItems.forEach((item) => {
      const list = dnsByHost.get(item.domain) || [];
      list.push(item);
      dnsByHost.set(item.domain, list);

      const root = findRootDomain(item.domain) || item.domain || `ip:${item.ip}`;
      const roots = ipToRoots.get(item.ip) || new Set<string>();
      roots.add(root);
      ipToRoots.set(item.ip, roots);
    });

  portItems.forEach((item) => {
      const list = portsByIp.get(item.ip) || [];
      list.push(item.port);
      portsByIp.set(item.ip, Array.from(new Set(list)));
      portCountByIp.set(item.ip, Array.from(new Set(list)).length);
    });

  aliveItems.forEach((item) => {
      aliveByUrl.set(item.url, item);
    });

  const clusters = new Map<string, any>();
  const ensureCluster = (rawKey: string, clusterType: 'domain' | 'host' | 'ip' = 'domain') => {
    const key = rawKey || 'unassigned';
    if (!clusters.has(key)) {
      clusters.set(key, {
        key,
        clusterType,
        title: key.startsWith('ip:') ? key.slice(3) : key,
        domains: new Set<string>(),
        subdomains: new Set<string>(),
        ips: new Set<string>(),
        ports: new Set<string>(),
        urls: new Set<string>(),
        alive: new Set<string>(),
        evidence: new Set<string>(),
      });
    }
    return clusters.get(key);
  };

  domains.forEach((domain) => {
    ensureCluster(domain).domains.add(domain);
  });

  subdomains.forEach((host) => {
      const root = findRootDomain(host) || host;
      const cluster = ensureCluster(root, root === host ? 'host' : 'domain');
      if (host === root) {
        cluster.domains.add(host);
      } else {
        cluster.subdomains.add(host);
      }
    });

  dnsItems.forEach((item) => {
      const root = findRootDomain(item.domain) || item.domain || `ip:${item.ip}`;
      const cluster = ensureCluster(root, root.startsWith('ip:') ? 'ip' : 'domain');
      if (item.domain) {
        if (item.domain === root) {
          cluster.domains.add(item.domain);
        } else {
          cluster.subdomains.add(item.domain);
        }
      }
      cluster.ips.add(item.ip);
      cluster.evidence.add(item.is_cdn ? `CDN:${item.cdn_vendor || 'unknown'}` : 'DNS直连');
    });

  incompleteDnsItems.forEach((item) => {
      const root = findRootDomain(item.domain) || item.domain;
      const cluster = ensureCluster(root, root === item.domain ? 'host' : 'domain');
      if (item.domain === root) {
        cluster.domains.add(item.domain);
      } else {
        cluster.subdomains.add(item.domain);
      }
      cluster.evidence.add(`DNS失败:${item.error}`);
    });

  portItems.forEach((item) => {
      const roots = Array.from(ipToRoots.get(item.ip) || new Set<string>([`ip:${item.ip}`]));
      roots.forEach((root) => {
        const cluster = ensureCluster(root, root.startsWith('ip:') ? 'ip' : 'domain');
        cluster.ips.add(item.ip);
        cluster.ports.add(`${item.ip}:${item.port}`);
        if (item.service) {
          cluster.evidence.add(item.service);
        }
      });
    });

  urlItems.forEach((item) => {
      const root = findRootDomain(item.host) || item.host || item.url;
      const cluster = ensureCluster(root, root.startsWith('ip:') ? 'ip' : 'domain');
      if (item.host) {
        if (item.host === root) {
          cluster.domains.add(item.host);
        } else {
          cluster.subdomains.add(item.host);
        }
      }
      (dnsByHost.get(item.host) || []).forEach((match) => {
        cluster.ips.add(match.ip);
      });
      if (item.port) {
        const dnsMatches = dnsByHost.get(item.host) || [];
        if (dnsMatches.length > 0) {
          dnsMatches.forEach((match) => cluster.ports.add(`${match.ip}:${item.port}`));
        } else {
          cluster.ports.add(`${item.host || 'host'}:${item.port}`);
        }
      }
      cluster.urls.add(item.url);
      cluster.evidence.add(item.source || 'URL构造');
      if (aliveByUrl.has(item.url)) {
        cluster.alive.add(item.url);
      }
    });

  aliveItems.forEach((item) => {
      const root = findRootDomain(item.host) || item.host || item.url;
      const cluster = ensureCluster(root, root.startsWith('ip:') ? 'ip' : 'domain');
      if (item.host) {
        if (item.host === root) {
          cluster.domains.add(item.host);
        } else {
          cluster.subdomains.add(item.host);
        }
      }
      cluster.urls.add(item.url);
      cluster.alive.add(item.url);
      if (item.statusCode) {
        cluster.evidence.add(`HTTP ${item.statusCode}`);
      }
    });

  const rowMap = new Map<string, AssetLineageRow>();
  const registerRow = (row: AssetLineageRow) => {
    const key = [row.root_domain, row.asset_node, row.ip, row.port, row.url].join('|');
    if (!rowMap.has(key)) {
      rowMap.set(key, row);
    }
  };

  const getPortSummaryForIp = (ip: string) => {
    const portCount = portCountByIp.get(ip) || 0;
    if (portCount === 0) {
      return '-';
    }
    if (portCount === 1) {
      return (portsByIp.get(ip) || [])[0] || '-';
    }
    return `${portCount}个开放端口`;
  };

  urlItems.forEach((item) => {
      const alive = aliveByUrl.get(item.url);
      const root = findRootDomain(item.host) || item.host || '-';
      const dnsMatches = dnsByHost.get(item.host) || [];
      if (dnsMatches.length > 0) {
        dnsMatches.forEach((match) => {
          const port = item.port || (portsByIp.get(match.ip) || [])[0] || '-';
          registerRow({
            key: `${root}|${item.host}|${match.ip}|${port}|${item.url}`,
            root_domain: root.startsWith('ip:') ? root.slice(3) : root,
            asset_node: item.host || '-',
            ip: match.ip,
            port,
            url: item.url,
            alive_status: alive ? `${alive.statusCode || '在线'}${alive.title ? ` · ${alive.title}` : ''}` : '-',
            source: [match.is_cdn ? `CDN:${match.cdn_vendor || 'unknown'}` : 'DNS', item.source || 'URL构造'].join(
              ' · '
            ),
          });
        });
        return;
      }

      registerRow({
        key: `${root}|${item.host}|-|${item.port || '-'}|${item.url}`,
        root_domain: root.startsWith('ip:') ? root.slice(3) : root,
        asset_node: item.host || '-',
        ip: '-',
        port: item.port || '-',
        url: item.url,
        alive_status: alive ? `${alive.statusCode || '在线'}${alive.title ? ` · ${alive.title}` : ''}` : '-',
        source: item.source || 'URL构造',
      });
    });

  dnsItems.forEach((item) => {
      const root = findRootDomain(item.domain) || item.domain || item.ip;
      const relatedUrls = urlItems.filter((urlItem) => urlItem.host === item.domain);
      if (relatedUrls.length > 0) {
        return;
      }

      registerRow({
        key: `${root}|${item.domain}|${item.ip}|${(portsByIp.get(item.ip) || [])[0] || '-'}|-`,
        root_domain: root.startsWith('ip:') ? root.slice(3) : root,
        asset_node: item.domain,
        ip: item.ip,
        port: getPortSummaryForIp(item.ip),
        url: '-',
        alive_status: '-',
        source: item.is_cdn ? `CDN:${item.cdn_vendor || 'unknown'}` : 'DNS直连',
      });
    });

  Array.from(portCountByIp.keys()).forEach((ip) => {
    const roots = Array.from(ipToRoots.get(ip) || new Set<string>([`ip:${ip}`]));
    roots.forEach((root) => {
      if (
        Array.from(rowMap.values()).some(
          (row) => row.root_domain === (root.startsWith('ip:') ? root.slice(3) : root) && row.ip === ip
        )
      ) {
        return;
      }
      registerRow({
        key: `${root}|${root}|${ip}|port-summary|-`,
        root_domain: root.startsWith('ip:') ? root.slice(3) : root,
        asset_node: root.startsWith('ip:') ? ip : root,
        ip,
        port: getPortSummaryForIp(ip),
        url: '-',
        alive_status: '-',
        source: '开放端口统计',
      });
    });
  });

  const hasCoverageForAsset = (rootDomain: string, assetNode: string) =>
    Array.from(rowMap.values()).some(
      (row) => row.root_domain === rootDomain && row.asset_node === assetNode
    );

  domains.forEach((domain) => {
    if (hasCoverageForAsset(domain, domain)) {
      return;
    }

    registerRow({
      key: `${domain}|${domain}|-|-|-`,
      root_domain: domain,
      asset_node: domain,
      ip: '-',
      port: '-',
      url: '-',
      alive_status: '-',
      source: '主域名种子 · 前端补全',
    });
  });

  subdomains.forEach((host) => {
    const root = findRootDomain(host) || host;
    if (hasCoverageForAsset(root, host)) {
      return;
    }

    registerRow({
      key: `${root}|${host}|-|-|-`,
      root_domain: root.startsWith('ip:') ? root.slice(3) : root,
      asset_node: host,
      ip: '-',
      port: '-',
      url: '-',
      alive_status: '-',
      source: host === root ? '主域名种子 · 前端补全' : '子域名结果 · 前端补全',
    });
  });

  const rows = Array.from(rowMap.values()).sort(
    (a, b) =>
      (a.root_domain || '').localeCompare(b.root_domain || '') ||
      (a.asset_node || '').localeCompare(b.asset_node || '') ||
      (a.ip || '').localeCompare(b.ip || '') ||
      (a.url || '').localeCompare(b.url || '')
  );

  const clusterItems: AssetLineageCluster[] = Array.from(clusters.values())
    .map((cluster: any) => ({
      key: cluster.key,
      title: cluster.title,
      clusterType: cluster.clusterType,
      domainCount: cluster.domains.size,
      subdomainCount: cluster.subdomains.size,
      ipCount: cluster.ips.size,
      portCount: cluster.ports.size,
      urlCount: cluster.urls.size,
      aliveCount: cluster.alive.size,
      domains: (Array.from(cluster.domains) as string[]).slice(0, 3),
      subdomains: (Array.from(cluster.subdomains) as string[]).slice(0, 4),
      ips: (Array.from(cluster.ips) as string[]).slice(0, 4),
      ports: (Array.from(cluster.ports) as string[]).slice(0, 4),
      urls: (Array.from(cluster.urls) as string[]).slice(0, 3),
      evidence: (Array.from(cluster.evidence) as string[]).slice(0, 3),
    }))
    .sort(
      (a, b) =>
        b.urlCount + b.portCount + b.ipCount + b.subdomainCount -
          (a.urlCount + a.portCount + a.ipCount + a.subdomainCount) ||
        a.title.localeCompare(b.title)
    );

  const stageCards: AssetLineageStageCard[] = [
    {
      key: 'domain',
      label: '主域名',
      count: domains.length,
      samples: domains.slice(0, 4),
      accent: '#38bdf8',
      importKey: 'domain',
    },
    {
      key: 'subdomain_result',
      label: '子域名',
      count: subdomains.length,
      samples: subdomains.slice(0, 4),
      accent: '#6366f1',
      importKey: 'subdomain_result',
    },
    {
      key: 'ip',
      label: 'IP / DNS',
      count: uniqueStrings(dnsItems.map((item) => item.ip)).length,
      samples: dnsItems.slice(0, 4).map((item) => `${item.domain} -> ${item.ip}`),
      accent: '#f59e0b',
      importKey: 'ip',
    },
    {
      key: 'port_scan_result',
      label: '端口',
      count: portItems.length,
      samples: portItems.slice(0, 4).map((item) => `${item.ip}:${item.port}`),
      accent: '#fb7185',
      importKey: 'port_scan_result',
    },
    {
      key: 'url',
      label: 'URL',
      count: urlItems.length,
      samples: urlItems.slice(0, 4).map((item) => item.url),
      accent: '#22c55e',
      importKey: 'url',
    },
    {
      key: 'alive_url',
      label: '测活',
      count: aliveItems.length,
      samples: aliveItems.slice(0, 4).map((item) => `${item.statusCode || '在线'} · ${item.url}`),
      accent: '#14b8a6',
      importKey: 'alive_url',
    },
  ];

  return {
    stageCards,
    rows,
    clusters: clusterItems,
  };
}

export function useAssetLineage(allDataPools: SettlementDataPool): AssetLineageViewData {
  return useMemo(() => buildAssetLineageViewData(allDataPools), [allDataPools]);
}
