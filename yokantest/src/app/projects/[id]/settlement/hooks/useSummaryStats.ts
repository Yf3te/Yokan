import { useMemo } from 'react';

import type {
  SettlementBackendSummary,
  SettlementDataPool,
  SettlementSummaryStats,
} from '../types';
import {
  getDNSMappingData,
  getIPAssetData,
  normalizeBruteForceResults,
  normalizeFileLeakEntries,
  normalizeFingerprintRecord,
} from '../utils';

export function useSummaryStats(
  allDataPools: SettlementDataPool,
  backendSummary?: SettlementBackendSummary | null
): SettlementSummaryStats {
  return useMemo(() => {
    const vulnerabilities = allDataPools.vulnerability_result || [];
    const fingerprints = (allDataPools.fingerprint_result || []).map((item: any, idx: number) =>
      normalizeFingerprintRecord(item, idx)
    );
    const fileLeaks = normalizeFileLeakEntries(allDataPools.file_leak_result || []);
    const bruteForce = normalizeBruteForceResults(allDataPools.brute_force_result || []);
    const urls = allDataPools.url || [];
    const aliveUrls = allDataPools.alive_url || [];
    const dnsMappings = getDNSMappingData(allDataPools);
    const ipAssets = getIPAssetData(allDataPools);
    const severityWeight: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1 };
    const summaryCounts = backendSummary?.counts || {};
    const vulnerabilitySeverity = {
      critical: Number(backendSummary?.vulnerabilitySeverity?.critical || 0),
      high: Number(backendSummary?.vulnerabilitySeverity?.high || 0),
      medium: Number(backendSummary?.vulnerabilitySeverity?.medium || 0),
      low: Number(backendSummary?.vulnerabilitySeverity?.low || 0),
    };

    if (!backendSummary) {
      vulnerabilities.forEach((item: any) => {
        const key = String(item.severity || '').toLowerCase();
        if (key in vulnerabilitySeverity) {
          vulnerabilitySeverity[key as keyof typeof vulnerabilitySeverity] += 1;
        }
      });
    }

    const verifiedVulnerabilities = backendSummary
      ? Number(backendSummary.verifiedVulnerabilities || 0)
      : vulnerabilities.filter(
          (item: any) =>
            item.request || item.metadata?.http_request || item.response || item.metadata?.http_response
        ).length;

    const fileLeakHighRiskCount = backendSummary
      ? Number(backendSummary.fileLeakHighRiskCount || 0)
      : fileLeaks.filter((item: any) =>
          ['critical', 'high'].includes(String(item.ai_risk_level || item.risk_level || '').toLowerCase())
        ).length;

    const backendIPCount = Number(summaryCounts.ip ?? 0);
    const derivedIPCount = ipAssets.length;
    const backendDNSCount = Number(summaryCounts.dns_result ?? 0);
    const derivedDNSCount = dnsMappings.length;

    const assetCounts = {
      initialInput: Number(summaryCounts.initial_input ?? allDataPools.initial_input?.length ?? 0),
      domains: Number(summaryCounts.domain ?? allDataPools.domain?.length ?? 0),
      ips: Math.max(backendIPCount, derivedIPCount),
      subdomains: Number(summaryCounts.subdomain_result ?? allDataPools.subdomain_result?.length ?? 0),
      ports: Number(summaryCounts.port_scan_result ?? allDataPools.port_scan_result?.length ?? 0),
      urls: Number(summaryCounts.url ?? urls.length),
      aliveUrls: Number(summaryCounts.alive_url ?? aliveUrls.length),
    };

    const assetInventoryCount =
      assetCounts.initialInput +
      assetCounts.domains +
      assetCounts.ips +
      assetCounts.subdomains +
      assetCounts.ports +
      assetCounts.urls;
    const aliveRate = assetCounts.urls > 0 ? Math.round((assetCounts.aliveUrls / assetCounts.urls) * 100) : 0;
    const dnsCdnCount = dnsMappings.filter((item: any) => item.is_cdn).length;

    const vulnerabilityGroups = new Map<
      string,
      { name: string; severity: string; count: number; sample: string }
    >();
    vulnerabilities.forEach((item: any) => {
      const name = item.vulnerability_name || item.name || '未命名漏洞';
      const severity = String(item.severity || 'low').toLowerCase();
      const sample = item.target || item.url || item.host || '';
      const existing = vulnerabilityGroups.get(name);
      if (!existing) {
        vulnerabilityGroups.set(name, { name, severity, count: 1, sample });
        return;
      }
      existing.count += 1;
      if ((severityWeight[severity] || 0) > (severityWeight[existing.severity] || 0)) {
        existing.severity = severity;
      }
      if (!existing.sample && sample) {
        existing.sample = sample;
      }
    });

    const topVulnerabilities = Array.from(vulnerabilityGroups.values())
      .sort(
        (a, b) =>
          (severityWeight[b.severity] || 0) - (severityWeight[a.severity] || 0) ||
          b.count - a.count ||
          a.name.localeCompare(b.name)
      )
      .slice(0, 5);

    const fingerprintGroups = new Map<string, { name: string; count: number; sample: string }>();
    fingerprints.forEach((item: any) => {
      const names = String(item.fingerprint || item.service || '未命名指纹')
        .split(',')
        .map((entry) => entry.trim())
        .filter(Boolean);

      names.forEach((name) => {
        const existing = fingerprintGroups.get(name);
        if (!existing) {
          fingerprintGroups.set(name, {
            name,
            count: 1,
            sample: item.target || item.url || item.ip || '',
          });
          return;
        }
        existing.count += 1;
      });
    });

    const topFingerprints = Array.from(fingerprintGroups.values())
      .sort((a, b) => b.count - a.count || a.name.localeCompare(b.name))
      .slice(0, 6);

    const leakSourceGroups = new Map<string, number>();
    fileLeaks.forEach((item: any) => {
      const source = item.source || 'unknown';
      leakSourceGroups.set(source, (leakSourceGroups.get(source) || 0) + 1);
    });

    const topLeakSources = Array.from(leakSourceGroups.entries())
      .map(([name, count]) => ({ name, count }))
      .sort((a, b) => b.count - a.count || a.name.localeCompare(b.name))
      .slice(0, 5);

    const recommendations: string[] = [];
    if (vulnerabilitySeverity.critical + vulnerabilitySeverity.high > 0) {
      recommendations.push(
        `优先复核 ${vulnerabilitySeverity.critical + vulnerabilitySeverity.high} 条高危/严重漏洞，并核对请求响应证据。`
      );
    }
    if (fileLeakHighRiskCount > 0) {
      recommendations.push(`文件泄露结果中有 ${fileLeakHighRiskCount} 条高风险项，建议优先进入“泄露”视图排查。`);
    }
    if (assetCounts.urls > 0 && aliveRate < 40) {
      recommendations.push(`URL 存活率仅 ${aliveRate}%，建议回看 URL 构造和测活链路是否需要补充。`);
    }
    if (dnsCdnCount > 0) {
      recommendations.push(`DNS 结果中有 ${dnsCdnCount} 条 CDN 资产，端口与漏洞分析时优先关注真实 IP / verified IP。`);
    }
    if (recommendations.length === 0) {
      recommendations.push('当前聚合结果结构完整，可从左侧模块逐项复核资产、漏洞、指纹与泄露结果。');
    }

    return {
      assetInventoryCount,
      assetCollectionCount: assetInventoryCount + assetCounts.aliveUrls,
      vulnerabilityCount: Number(summaryCounts.vulnerability_result ?? vulnerabilities.length),
      fingerprintCount: Number(summaryCounts.fingerprint_result ?? fingerprints.length),
      fileLeakCount: Number(summaryCounts.file_leak_result ?? fileLeaks.length),
      bruteForceCount: bruteForce.length,
      aliveUrlCount: assetCounts.aliveUrls,
      aliveRate,
      verifiedVulnerabilities,
      fileLeakHighRiskCount,
      dnsMappingCount: Math.max(backendDNSCount, derivedDNSCount),
      dnsCdnCount,
      loadedModuleCount: Object.keys(allDataPools).filter(
        (key) => Array.isArray(allDataPools[key]) && allDataPools[key].length > 0
      ).length,
      assetCounts,
      vulnerabilitySeverity,
      topVulnerabilities,
      topFingerprints,
      topLeakSources,
      recommendations,
      assetFlow: [
        { key: 'initial_input', label: '初始输入', count: assetCounts.initialInput },
        { key: 'domain', label: '主域名', count: assetCounts.domains },
        { key: 'subdomain_result', label: '子域名', count: assetCounts.subdomains },
        { key: 'ip', label: 'IP / DNS映射', count: assetCounts.ips },
        { key: 'port_scan_result', label: '端口', count: assetCounts.ports },
        { key: 'url', label: 'URL', count: assetCounts.urls },
        { key: 'alive_url', label: '测活', count: assetCounts.aliveUrls },
      ],
    };
  }, [allDataPools, backendSummary]);
}
