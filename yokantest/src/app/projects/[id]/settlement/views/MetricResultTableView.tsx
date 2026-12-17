import React from 'react';
import { Button, Tag, Tooltip } from 'antd';
import type { TableProps } from 'antd';

import TargetActionText from '@/components/TargetActionText';
import YokanVirtualTable from '@/components/YokanVirtualTable';

import type { SettlementDataPool } from '../types';
import {
  DNS_UNLINKED_DOMAIN_LABEL,
  formatFileSize,
  getDNSMappingData,
  getIPAssetData,
  normalizeBruteForceResults,
  normalizeFileLeakEntries,
  normalizeFingerprintRecord,
  vulnerabilityHasProof,
} from '../utils';
import styles from '../page.module.css';

export type SettlementMetricKey =
  | 'assets'
  | 'domains'
  | 'subdomains'
  | 'dns'
  | 'ips'
  | 'ports'
  | 'web'
  | 'fingerprints'
  | 'vulnerabilities'
  | 'leaks'
  | 'brute_force'
  | 'tools'
  | 'priority';

export interface SettlementMetricRow {
  key: string;
  metric: SettlementMetricKey;
  kind: 'asset' | 'fingerprint' | 'vulnerability' | 'leak' | 'brute_force' | 'tool' | 'priority';
  type: string;
  value: string;
  target: string;
  source: string;
  sourceDetail: string;
  status: string;
  evidence: string;
  time: string;
  raw?: any;
}

interface BuildMetricRowsOptions {
  metricKey: SettlementMetricKey;
  allDataPools: SettlementDataPool;
}

interface MetricResultTableViewProps {
  metricLabel: string;
  rows: SettlementMetricRow[];
  loading?: boolean;
  onOpenVulnerabilityDetail?: (record: any) => void;
}

const SOURCE_FALLBACK = '结算聚合';
type MetricColumns = NonNullable<TableProps<SettlementMetricRow>['columns']>;

const toText = (value: unknown): string => {
  if (value == null) return '';
  if (typeof value === 'string') return value.trim();
  if (typeof value === 'number' || typeof value === 'boolean') return String(value).trim();
  return '';
};

const firstText = (...values: unknown[]) => {
  for (const value of values) {
    const text = toText(value);
    if (text) return text;
  }
  return '';
};

const listText = (...values: unknown[]) => {
  const parts = values
    .flatMap((value) => (Array.isArray(value) ? value : [value]))
    .map(toText)
    .filter(Boolean);
  return Array.from(new Set(parts)).join(', ');
};

const valueOf = (record: any, ...keys: string[]) => {
  if (!record || typeof record !== 'object') return '';
  for (const key of keys) {
    const text = toText(record[key]);
    if (text) return text;
  }
  return '';
};

const compareText = (a: unknown, b: unknown) =>
  toText(a).localeCompare(toText(b), 'zh-CN', {
    numeric: true,
    sensitivity: 'base',
  });

const compareRowText = (key: keyof SettlementMetricRow) => (a: SettlementMetricRow, b: SettlementMetricRow) =>
  compareText(a[key], b[key]);

const actionLabelOf = (record: SettlementMetricRow) =>
  record.kind === 'vulnerability' || (record.kind === 'priority' && record.type === '漏洞') ? '详情' : '-';

const sourceOf = (record: any, fallback: string) => {
  const metadata = record?.metadata || record?.meta || {};
  return firstText(
    record?.source,
    record?.source_name,
    record?.source_type,
    record?.data_source,
    record?.discovery_source,
    record?.tool_name,
    record?.task_name,
    record?.scanner,
    record?.engine,
    metadata?.source,
    metadata?.source_name,
    metadata?.tool_name,
    fallback,
    SOURCE_FALLBACK,
  );
};

const sourceDetailOf = (record: any, dataType: string) =>
  listText(
    dataType,
    firstText(record?.execution_id, record?.task_id, record?.taskId)
      ? `执行/任务 ${firstText(record?.execution_id, record?.task_id, record?.taskId)}`
      : '',
    firstText(record?.source_id) ? `来源 ${firstText(record?.source_id)}` : '',
    firstText(record?.parent_id) ? `父级 ${firstText(record?.parent_id)}` : '',
    firstText(record?.result_key) ? `键 ${firstText(record?.result_key)}` : '',
  ) || dataType;

const timeOf = (record: any) =>
  firstText(record?.created_at, record?.updated_at, record?.captured_at, record?.timestamp, record?.time);

const makeRow = (
  metric: SettlementMetricKey,
  kind: SettlementMetricRow['kind'],
  type: string,
  item: any,
  index: number,
  fallbackSource: string,
  overrides: Partial<SettlementMetricRow>,
): SettlementMetricRow => ({
  key: `${metric}-${type}-${overrides.value || index}-${index}`,
  metric,
  kind,
  type,
  value: overrides.value || firstText(item?.value, item?.url, item?.target, item) || '-',
  target: overrides.target || firstText(item?.target, item?.url, item?.host, item?.domain, item?.ip) || '-',
  source: overrides.source || sourceOf(item, fallbackSource),
  sourceDetail: overrides.sourceDetail || sourceDetailOf(item, type),
  status: overrides.status || firstText(item?.status, item?.status_code, item?.state) || '-',
  evidence: overrides.evidence || firstText(item?.evidence, item?.description, item?.title, item?.message) || '-',
  time: overrides.time || timeOf(item) || '-',
  raw: overrides.raw ?? item,
});

const simpleAssetRows = (
  metric: SettlementMetricKey,
  type: string,
  items: any[],
  fallbackSource: string,
  pickValue: (item: any) => string,
  pickTarget: (item: any) => string = pickValue,
  pickStatus: (item: any) => string = (item) => firstText(item?.status, item?.status_code),
  pickEvidence: (item: any) => string = (item) => firstText(item?.title, item?.service, item?.banner, item?.description),
) =>
  (Array.isArray(items) ? items : []).map((item, index) =>
    makeRow(metric, 'asset', type, item, index, fallbackSource, {
      value: pickValue(item),
      target: pickTarget(item),
      status: pickStatus(item),
      evidence: pickEvidence(item),
    })
  );

const buildAssetRows = (metricKey: SettlementMetricKey, allDataPools: SettlementDataPool) => {
  const domains = simpleAssetRows(
    metricKey,
    '根域名',
    allDataPools.domain || [],
    '根域名输入/资产导入',
    (item) => firstText(item?.domain, item?.value, item),
  );
  const subdomains = simpleAssetRows(
    metricKey,
    '子域名',
    allDataPools.subdomain_result || [],
    '子域名扫描',
    (item) => firstText(item?.subdomain, item?.domain, item?.host, item?.value, item),
    (item) => firstText(item?.root_domain, item?.domain, item?.host, item?.value, item),
    (item) => firstText(item?.status, item?.alive_status, item?.status_code),
    (item) => firstText(item?.ip, item?.title, item?.cdn_name, item?.error),
  );
  const dns = getDNSMappingData(allDataPools).map((item: any, index: number) =>
    makeRow(metricKey, 'asset', 'DNS记录', item, index, 'DNS解析/IP映射', {
      value: firstText(item.domain),
      target: firstText(item.ip),
      status: item.is_cdn ? 'CDN' : firstText(item.status, item.status_code) || '解析',
      evidence:
        item.domain === DNS_UNLINKED_DOMAIN_LABEL || item.domain_missing
          ? listText('历史结果缺少域名字段，请重新执行 DNS 解析以生成精确关联', item.all_ips, item.cdn_name, item.error)
          : listText(item.all_ips, item.cdn_name, item.error),
    })
  );
  const ips = simpleAssetRows(
    metricKey,
    'IP',
    getIPAssetData(allDataPools),
    'DNS解析/IP资产',
    (item) => firstText(item?.ip, item?.display_ip, item?.main_ip),
    (item) => listText(item?.domain, item?.subdomain, item?.domains, item?.all_domains),
    (item) => item?.is_cdn ? 'CDN' : firstText(item?.status, item?.status_code),
    (item) => listText(item?.all_domains, item?.cdn_name, item?.error),
  );
  const ports = simpleAssetRows(
    metricKey,
    '端口',
    allDataPools.port_scan_result || [],
    '端口扫描',
    (item) => {
      const host = firstText(item?.host, item?.ip, item?.target);
      const port = firstText(item?.port);
      return host && port ? `${host}:${port}` : firstText(item?.url, item?.value, host, port);
    },
    (item) => firstText(item?.host, item?.ip, item?.target),
    (item) => firstText(item?.status, item?.state, item?.protocol),
    (item) => listText(item?.service, item?.banner, item?.title),
  );
  const urls = simpleAssetRows(
    metricKey,
    'URL',
    allDataPools.url || [],
    'URL构造',
    (item) => firstText(item?.url, item?.value, item),
    (item) => firstText(item?.domain, item?.host, item?.ip),
    (item) => firstText(item?.status, item?.status_code),
    (item) => firstText(item?.title, item?.path),
  );
  const aliveUrls = simpleAssetRows(
    metricKey,
    'WEB测活',
    allDataPools.alive_url || [],
    'URL测活',
    (item) => firstText(item?.url, item?.value, item),
    (item) => firstText(item?.host, item?.domain, item?.ip),
    (item) => firstText(item?.status_code, item?.status),
    (item) => listText(item?.title, item?.server, item?.response_time && `${item.response_time}ms`),
  );

  switch (metricKey) {
    case 'domains':
      return domains;
    case 'subdomains':
      return subdomains;
    case 'dns':
      return dns;
    case 'ips':
      return ips;
    case 'ports':
      return ports;
    case 'web':
      return aliveUrls;
    case 'assets':
    default:
      return [
        ...simpleAssetRows(
          metricKey,
          '初始输入',
          allDataPools.initial_input || [],
          '用户输入/项目种子',
          (item) => firstText(item?.value, item?.target, item?.url, item),
        ),
        ...domains,
        ...subdomains,
        ...ips,
        ...ports,
        ...urls,
        ...aliveUrls,
      ];
  }
};

const buildFingerprintRows = (metricKey: SettlementMetricKey, allDataPools: SettlementDataPool) =>
  (allDataPools.fingerprint_result || [])
    .map((item: any, index: number) => normalizeFingerprintRecord(item, index))
    .map((item: any, index: number) =>
      makeRow(metricKey, 'fingerprint', item.record_type || '指纹', item, index, '指纹识别', {
        value: firstText(item.target, item.url, item.ip),
        target: firstText(item.fingerprint, item.service),
        status: firstText(item.status_code, item.status),
        evidence: listText(item.title, item.service, item.version, item.confidence && `置信度 ${item.confidence}`),
      })
    );

const severityLabel = (value: unknown) => {
  const severity = String(value || '').toLowerCase();
  return severity ? severity.toUpperCase() : '-';
};

const buildVulnerabilityRows = (
  metricKey: SettlementMetricKey,
  allDataPools: SettlementDataPool,
  priorityOnly = false,
) =>
  (allDataPools.vulnerability_result || [])
    .filter((item: any) =>
      priorityOnly ? ['critical', 'high'].includes(String(item.severity || '').toLowerCase()) : true
    )
    .map((item: any, index: number) =>
      makeRow(metricKey, priorityOnly ? 'priority' : 'vulnerability', '漏洞', item, index, '漏洞检测', {
        value: firstText(item.vulnerability_name, item.name, item.poc_name, '未命名漏洞'),
        target: firstText(item.target, item.host, item.url),
        status: severityLabel(item.severity),
        evidence: listText(
          vulnerabilityHasProof(item) ? '已携带请求/响应' : '待复核',
          item.description,
          item.matcher,
        ),
      })
    );

const buildLeakRows = (metricKey: SettlementMetricKey, allDataPools: SettlementDataPool, priorityOnly = false) =>
  normalizeFileLeakEntries(allDataPools.file_leak_result || [])
    .filter((item: any) =>
      priorityOnly
        ? ['critical', 'high'].includes(String(item.ai_risk_level || item.risk_level || '').toLowerCase())
        : true
    )
    .map((item: any, index: number) =>
      makeRow(metricKey, priorityOnly ? 'priority' : 'leak', '文件泄露', item, index, '文件泄露扫描', {
        value: firstText(item.full_url, item.display_path, item.file_path),
        target: firstText(item.file_path, item.display_path),
        status: firstText(item.ai_risk_level, item.risk_level, item.status_code),
        evidence: listText(item.ai_comment, item.content_size && formatFileSize(item.content_size), item.is_verified ? '已验证' : ''),
      })
    );

const buildBruteForceRows = (metricKey: SettlementMetricKey, allDataPools: SettlementDataPool) =>
  normalizeBruteForceResults(allDataPools.brute_force_result || []).map((item: any, index: number) =>
    makeRow(metricKey, metricKey === 'priority' ? 'priority' : 'brute_force', '爆破', item, index, '弱口令/爆破检测', {
      value: firstText(item.target, item.url, item.host, item.ip, item.service),
      target: listText(item.username, item.account, item.password ? '发现凭据' : ''),
      status: firstText(item.status, item.result, item.success === true ? '成功' : ''),
      evidence: listText(item.protocol, item.port, item.message, item.evidence),
    })
  );

const buildToolRows = (metricKey: SettlementMetricKey, allDataPools: SettlementDataPool) => {
  const items = (allDataPools.url_derived_result || []).length > 0
    ? allDataPools.url_derived_result || []
    : allDataPools.url_derived || [];

  return items.map((item: any, index: number) =>
    makeRow(metricKey, 'tool', '工具输出', item, index, '工具执行/Misc', {
      value: firstText(item.url, item.target, item.value, item.output, item.command_output),
      target: firstText(item.tool_name, item.tool, item.command, item.type),
      status: firstText(item.status, item.exit_code, item.result),
      evidence: firstText(item.title, item.message, item.description, item.raw_output),
    })
  );
};

export const buildSettlementMetricRows = ({ metricKey, allDataPools }: BuildMetricRowsOptions) => {
  switch (metricKey) {
    case 'fingerprints':
      return buildFingerprintRows(metricKey, allDataPools);
    case 'vulnerabilities':
      return buildVulnerabilityRows(metricKey, allDataPools);
    case 'leaks':
      return buildLeakRows(metricKey, allDataPools);
    case 'brute_force':
      return buildBruteForceRows(metricKey, allDataPools);
    case 'tools':
      return buildToolRows(metricKey, allDataPools);
    case 'priority':
      return [
        ...buildVulnerabilityRows(metricKey, allDataPools, true),
        ...buildLeakRows(metricKey, allDataPools, true),
        ...buildBruteForceRows(metricKey, allDataPools),
      ];
    default:
      return buildAssetRows(metricKey, allDataPools);
  }
};

const statusColor = (record: SettlementMetricRow) => {
  const status = record.status.toLowerCase();
  if (status.includes('critical') || status.includes('严重') || status.includes('成功')) return 'red';
  if (status.includes('high') || status.includes('高')) return 'orange';
  if (status.includes('medium') || status.includes('中')) return 'gold';
  if (status.includes('low') || status.includes('低') || status.includes('200') || status.includes('解析')) return 'green';
  if (status.includes('cdn')) return 'cyan';
  return 'default';
};

const textCell = (text: unknown) => {
  const value = toText(text) || '-';
  return (
  <Tooltip title={value}>
    <span className={styles.metricCellText}>{value}</span>
  </Tooltip>
  );
};

const targetActionCell = (text: unknown) => {
  const value = toText(text) || '-';
  return <TargetActionText value={value} className={styles.metricCellText} />;
};

const escapeCSVCell = (value: unknown) => `"${String(value ?? '').replace(/"/g, '""')}"`;

export const exportSettlementMetricRowsCSV = (
  metricKey: SettlementMetricKey,
  metricLabel: string,
  rows: SettlementMetricRow[],
) => {
  if (typeof window === 'undefined' || rows.length === 0) {
    return false;
  }

  const csvContent = [
    '类型,结果值,关联目标,获取来源,来源详情,状态/风险,证据/备注,时间',
    ...rows.map((row) =>
      [
        row.type,
        row.value,
        row.target,
        row.source,
        row.sourceDetail,
        row.status,
        row.evidence,
        row.time,
      ]
        .map(escapeCSVCell)
        .join(',')
    ),
  ].join('\n');

  const blob = new Blob([`\ufeff${csvContent}`], { type: 'text/csv;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = `settlement_${metricKey}_${metricLabel}_${Date.now()}.csv`;
  anchor.click();
  URL.revokeObjectURL(url);
  return true;
};

export function MetricResultTableView({
  metricLabel,
  rows,
  loading,
  onOpenVulnerabilityDetail,
}: MetricResultTableViewProps) {
  const columns: MetricColumns = [
    {
      title: '类型',
      dataIndex: 'type',
      key: 'type',
      width: 84,
      sorter: compareRowText('type'),
      render: (value: string) => <Tag className={styles.metricTypeTag}>{value}</Tag>,
    },
    {
      title: '结果值',
      dataIndex: 'value',
      key: 'value',
      width: 230,
      sorter: compareRowText('value'),
      render: targetActionCell,
    },
    {
      title: '关联目标',
      dataIndex: 'target',
      key: 'target',
      width: 190,
      sorter: compareRowText('target'),
      render: targetActionCell,
    },
    {
      title: '获取来源',
      dataIndex: 'source',
      key: 'source',
      width: 170,
      sorter: (a, b) => compareText(`${a.source} ${a.sourceDetail}`, `${b.source} ${b.sourceDetail}`),
      render: (source: string, record: SettlementMetricRow) => (
        <Tooltip title={record.sourceDetail}>
          <span className={styles.metricSourceCell}>
            <Tag className={styles.metricSourceTag}>{source}</Tag>
            <span className={styles.metricSourceDetail}>{record.sourceDetail}</span>
          </span>
        </Tooltip>
      ),
    },
    {
      title: '状态/风险',
      dataIndex: 'status',
      key: 'status',
      width: 100,
      sorter: compareRowText('status'),
      render: (_: string, record: SettlementMetricRow) => (
        <Tag color={statusColor(record)} className={styles.metricStatusTag}>
          {record.status || '-'}
        </Tag>
      ),
    },
    {
      title: '证据/备注',
      dataIndex: 'evidence',
      key: 'evidence',
      width: 230,
      sorter: compareRowText('evidence'),
      render: textCell,
    },
    {
      title: '时间',
      dataIndex: 'time',
      key: 'time',
      width: 124,
      sorter: compareRowText('time'),
      render: textCell,
    },
    {
      title: '操作',
      key: 'action',
      width: 58,
      align: 'center' as const,
      sorter: (a, b) => compareText(actionLabelOf(a), actionLabelOf(b)),
      render: (_: unknown, record: SettlementMetricRow) =>
        record.kind === 'vulnerability' || (record.kind === 'priority' && record.type === '漏洞') ? (
          <Button size="small" type="link" onClick={() => onOpenVulnerabilityDetail?.(record.raw)}>
            详情
          </Button>
        ) : (
          <span className={styles.metricCellMuted}>-</span>
        ),
    },
  ];

  return (
    <div className={styles.metricTableShell}>
      <YokanVirtualTable<SettlementMetricRow>
        columns={columns}
        dataSource={rows}
        rowKey="key"
        size="small"
        loading={loading}
        rowHeight={42}
        className={`${styles.metricResultTable} site-screenshot-fixed-table`}
        pagination={{
          pageSize: 50,
          showSizeChanger: true,
          pageSizeOptions: ['20', '50', '100', '200'],
          showTotal: (total) => `${metricLabel} 共 ${total} 条`,
          size: 'small',
        }}
      />
    </div>
  );
}
