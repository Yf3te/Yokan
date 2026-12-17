import React from 'react';
import { Button } from 'antd';

import type { SettlementSummaryStats, SettlementViewKey } from '../types';

import styles from './OverviewView.module.css';

interface OverviewViewProps {
  stats: SettlementSummaryStats;
  moduleCounts: Array<{ key: SettlementViewKey; label: string; count: number }>;
  allDataPools: Record<string, any[]>;
  onOpenView: (view: SettlementViewKey) => void;
}

type ChartStyle = React.CSSProperties & Record<'--value' | '--color' | '--bar', string>;
type DonutStyle = React.CSSProperties & Record<'--critical' | '--high' | '--medium' | '--low', string>;

const severityItems: Array<{
  key: keyof SettlementSummaryStats['vulnerabilitySeverity'];
  label: string;
  color: string;
  className: string;
}> = [
  { key: 'critical', label: '严重', color: '#dc2626', className: styles.severityCritical },
  { key: 'high', label: '高危', color: '#f97316', className: styles.severityHigh },
  { key: 'medium', label: '中危', color: '#eab308', className: styles.severityMedium },
  { key: 'low', label: '低危', color: '#22c55e', className: styles.severityLow },
];

const moduleColors: Record<string, string> = {
  asset_lineage: '#2563eb',
  fingerprint_result: '#0f766e',
  vulnerability_result: '#dc2626',
  file_leak_result: '#d97706',
  brute_force_result: '#7c3aed',
  url_derived: '#0284c7',
};

const assetColors = ['#64748b', '#2563eb', '#0f766e', '#0284c7', '#7c3aed', '#d97706', '#16a34a'];

const percent = (value: number, total: number) => (total > 0 ? Math.round((value / total) * 100) : 0);

const extractIP = (item: any): string => {
  if (typeof item === 'string') return item;
  return String(item?.ip || item?.host || item?.value || item?.display_ip || item?.main_ip || '').trim();
};

const ipSegmentKey = (ip: string, level: 'b' | 'c') => {
  const parts = ip.split('.').filter(Boolean);
  if (parts.length !== 4 || parts.some((part) => Number.isNaN(Number(part)))) return '';
  return level === 'b' ? `${parts[0]}.${parts[1]}.0.0/16` : `${parts[0]}.${parts[1]}.${parts[2]}.0/24`;
};

const extractDomain = (item: any): string => {
  if (typeof item === 'string') return item;
  return String(item?.domain || item?.subdomain || item?.host || item?.value || '').trim().toLowerCase();
};

const rootDomainOf = (domain: string) => {
  const clean = domain.replace(/^https?:\/\//, '').split('/')[0].split(':')[0].replace(/^\*\./, '');
  const parts = clean.split('.').filter(Boolean);
  if (parts.length <= 2) return clean;
  return parts.slice(-2).join('.');
};

const buildTopCounts = (items: string[], limit = 20) => {
  const counts = new Map<string, number>();
  items.filter(Boolean).forEach((item) => counts.set(item, (counts.get(item) || 0) + 1));
  return Array.from(counts.entries())
    .map(([name, count]) => ({ name, count }))
    .sort((a, b) => b.count - a.count || a.name.localeCompare(b.name))
    .slice(0, limit);
};

const barStyle = (value: number, max: number, color: string): ChartStyle => ({
  '--value': `${Math.max(4, percent(value, max))}%`,
  '--color': color,
  '--bar': color,
});

export function OverviewView({ stats, moduleCounts, allDataPools, onOpenView }: OverviewViewProps) {
  const highRisk =
    stats.vulnerabilitySeverity.critical +
    stats.vulnerabilitySeverity.high +
    stats.fileLeakHighRiskCount +
    stats.bruteForceCount;
  const assetRows = stats.assetFlow.filter((item) => item.count > 0 || item.key === 'initial_input');
  const severityTotal = severityItems.reduce((sum, item) => sum + stats.vulnerabilitySeverity[item.key], 0);
  const criticalPct = percent(stats.vulnerabilitySeverity.critical, severityTotal);
  const highPct = percent(stats.vulnerabilitySeverity.high, severityTotal);
  const mediumPct = percent(stats.vulnerabilitySeverity.medium, severityTotal);
  const lowPct = Math.max(0, 100 - criticalPct - highPct - mediumPct);
  const donutStyle: DonutStyle = {
    '--critical': `${criticalPct}%`,
    '--high': `${criticalPct + highPct}%`,
    '--medium': `${criticalPct + highPct + mediumPct}%`,
    '--low': `${criticalPct + highPct + mediumPct + lowPct}%`,
  };
  const maxAssetCount = Math.max(...assetRows.map((item) => item.count), 1);
  const maxModuleCount = Math.max(...moduleCounts.map((item) => item.count), 1);
  const ipValues = Array.from(new Set([...(allDataPools.ip || []), ...(allDataPools.dns_mapping || [])].map(extractIP).filter(Boolean)));
  const cSegmentStats = buildTopCounts(ipValues.map((ip) => ipSegmentKey(ip, 'c')), 30);
  const bSegmentStats = buildTopCounts(ipValues.map((ip) => ipSegmentKey(ip, 'b')), 30);
  const subdomainRoots = (allDataPools.subdomain_result || [])
    .map(extractDomain)
    .map(rootDomainOf)
    .filter(Boolean);
  const rootDomainStats = buildTopCounts(subdomainRoots, 30);

  const riskCards = [
    { label: '高优先', value: highRisk, color: '#dc2626' },
    { label: '漏洞', value: stats.vulnerabilityCount, color: '#f97316' },
    { label: '泄露', value: stats.fileLeakCount, color: '#d97706' },
    { label: '爆破', value: stats.bruteForceCount, color: '#7c3aed' },
    { label: '已验证', value: stats.verifiedVulnerabilities, color: '#16a34a' },
    { label: '存活率', value: `${stats.aliveRate}%`, color: '#2563eb' },
  ];

  return (
    <div className={styles.overview}>
      <section className={`${styles.section} ${styles.hero}`}>
        <div className={styles.title}>态势</div>
        <div className={styles.riskCards}>
          {riskCards.map((item) => (
            <div key={item.label} className={styles.riskCard} style={{ '--color': item.color } as React.CSSProperties}>
              <span>{item.label}</span>
              <strong>{item.value}</strong>
            </div>
          ))}
        </div>
      </section>

      <section className={`${styles.section} ${styles.donutSection}`}>
        <div className={styles.title}>漏洞分布</div>
        <div className={styles.donutWrap}>
          <div className={styles.donut} style={donutStyle}>
            <span>{severityTotal}</span>
            <em>漏洞</em>
          </div>
          <div className={styles.legendList}>
            {severityItems.map((item) => (
              <div key={item.key} className={styles.legendRow} style={{ '--color': item.color } as React.CSSProperties}>
                <span className={item.className}>{item.label}</span>
                <strong>{stats.vulnerabilitySeverity[item.key]}</strong>
              </div>
            ))}
          </div>
        </div>
      </section>

      <section className={styles.section}>
        <div className={styles.title}>资产流</div>
        <div className={styles.verticalBars}>
          {assetRows.map((item, index) => (
            <div key={item.key} className={styles.verticalBarItem}>
              <div className={styles.verticalBarTrack}>
                <span style={barStyle(item.count, maxAssetCount, assetColors[index % assetColors.length])} />
              </div>
              <strong>{item.count}</strong>
              <em>{item.label}</em>
            </div>
          ))}
        </div>
      </section>

      <section className={styles.section}>
        <div className={styles.title}>数据面</div>
        <div className={styles.moduleBars}>
          {moduleCounts.map((item) => (
            <button key={item.key} type="button" onClick={() => onOpenView(item.key)}>
              <span>{item.label}</span>
              <div className={styles.moduleTrack}>
                <i style={barStyle(item.count, maxModuleCount, moduleColors[item.key] || '#2563eb')} />
              </div>
              <strong>{item.count}</strong>
            </button>
          ))}
        </div>
      </section>

      <section className={styles.section}>
        <div className={styles.title}>漏洞聚合</div>
        <div className={`${styles.list} ${styles.scrollList}`}>
          {stats.topVulnerabilities.length > 0 ? (
            stats.topVulnerabilities.map((item) => (
              <button key={`${item.name}-${item.severity}`} type="button" onClick={() => onOpenView('vulnerability_result')}>
                <span>{item.name}</span>
                <strong>{item.count}</strong>
              </button>
            ))
          ) : (
            <span className={styles.empty}>暂无漏洞</span>
          )}
        </div>
      </section>

      <section className={styles.section}>
        <div className={styles.title}>指纹排行</div>
        <div className={`${styles.list} ${styles.scrollList}`}>
          {stats.topFingerprints.length > 0 ? (
            stats.topFingerprints.map((item) => (
              <button key={item.name} type="button" onClick={() => onOpenView('fingerprint_result')}>
                <span>{item.name}</span>
                <strong>{item.count}</strong>
              </button>
            ))
          ) : (
            <span className={styles.empty}>暂无指纹</span>
          )}
        </div>
      </section>

      <section className={styles.section}>
        <div className={styles.title}>泄露来源</div>
        <div className={`${styles.list} ${styles.scrollList}`}>
          {stats.topLeakSources.length > 0 ? (
            stats.topLeakSources.map((item) => (
              <button key={item.name} type="button" onClick={() => onOpenView('file_leak_result')}>
                <span>{item.name}</span>
                <strong>{item.count}</strong>
              </button>
            ))
          ) : (
            <span className={styles.empty}>暂无泄露</span>
          )}
        </div>
      </section>

      <section className={styles.section}>
        <div className={styles.title}>C 段统计</div>
        <div className={`${styles.list} ${styles.scrollList}`}>
          {cSegmentStats.length > 0 ? (
            cSegmentStats.map((item) => (
              <button key={item.name} type="button" onClick={() => onOpenView('asset_lineage')}>
                <span>{item.name}</span>
                <strong>{item.count}</strong>
              </button>
            ))
          ) : (
            <span className={styles.empty}>暂无 IP</span>
          )}
        </div>
      </section>

      <section className={styles.section}>
        <div className={styles.title}>B 段统计</div>
        <div className={`${styles.list} ${styles.scrollList}`}>
          {bSegmentStats.length > 0 ? (
            bSegmentStats.map((item) => (
              <button key={item.name} type="button" onClick={() => onOpenView('asset_lineage')}>
                <span>{item.name}</span>
                <strong>{item.count}</strong>
              </button>
            ))
          ) : (
            <span className={styles.empty}>暂无 IP</span>
          )}
        </div>
      </section>

      <section className={styles.section}>
        <div className={styles.title}>主域名</div>
        <div className={`${styles.list} ${styles.scrollList}`}>
          {rootDomainStats.length > 0 ? (
            rootDomainStats.map((item) => (
              <button key={item.name} type="button" onClick={() => onOpenView('asset_lineage')}>
                <span>{item.name}</span>
                <strong>{item.count}</strong>
              </button>
            ))
          ) : (
            <span className={styles.empty}>暂无子域名</span>
          )}
        </div>
      </section>

      <section className={`${styles.section} ${styles.wide}`}>
        <div className={styles.title}>处置队列</div>
        <div className={styles.actions}>
          {stats.recommendations.map((item, index) => (
            <div key={`${item}-${index}`} className={styles.actionRow}>
              <span>{index + 1}</span>
              <strong>{item}</strong>
            </div>
          ))}
        </div>
      </section>

      <section className={`${styles.section} ${styles.wide} ${styles.footer}`}>
        <span>资产 {stats.assetCollectionCount}</span>
        <span>URL {stats.assetCounts.urls}</span>
        <span>测活 {stats.aliveUrlCount}</span>
        <span>DNS {stats.dnsMappingCount}</span>
        <span>CDN {stats.dnsCdnCount}</span>
        <span>模块 {stats.loadedModuleCount}</span>
        <Button size="small" onClick={() => onOpenView('vulnerability_result')}>看漏洞</Button>
        <Button size="small" onClick={() => onOpenView('asset_lineage')}>看链路</Button>
      </section>
    </div>
  );
}
