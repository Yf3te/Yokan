import React from 'react';
import {
  ApiOutlined,
  CheckCircleOutlined,
  CloudServerOutlined,
  ClusterOutlined,
  GlobalOutlined,
  ImportOutlined,
  LinkOutlined,
} from '@ant-design/icons';
import { Button, Empty, Tag, Typography } from 'antd';

import YokanVirtualTable from '@/components/YokanVirtualTable';

import type { AssetLineageViewData, SettlementDataPool } from '../types';
import { renderColumnContent, renderUrlWithButton, tableContainerStyle } from './shared';

const { Text: TypoText } = Typography;

interface AssetLineageViewProps {
  data: AssetLineageViewData;
  allDataPools: SettlementDataPool;
  totalAssetCount: number;
  aliveCount: number;
  importingAsset: string | null;
  loading?: boolean;
  page: number;
  pageSize: number;
  rowTotal: number;
  onPageChange: (page: number, pageSize: number) => void;
  onImportAsset: (assetKey: string) => void;
}

const surfaceStyle: React.CSSProperties = {
  minHeight: 0,
  display: 'flex',
  flexDirection: 'column',
  gap: 10,
  padding: 10,
  borderRadius: 10,
  border: '1px solid var(--settlement-line)',
  background: 'var(--settlement-subtle)',
};

export function AssetLineageView({
  data,
  allDataPools,
  totalAssetCount,
  aliveCount,
  importingAsset,
  loading = false,
  page,
  pageSize,
  rowTotal,
  onPageChange,
  onImportAsset,
}: AssetLineageViewProps) {
  const columns = [
    {
      title: '主域名',
      dataIndex: 'root_domain',
      key: 'root_domain',
      width: 140,
      ellipsis: true,
      render: (value: string) => renderColumnContent(value || '-'),
    },
    {
      title: '子域名 / 关联资产',
      dataIndex: 'asset_node',
      key: 'asset_node',
      width: 220,
      ellipsis: true,
      render: (value: string) => renderColumnContent(value || '-'),
    },
    {
      title: 'IP',
      dataIndex: 'ip',
      key: 'ip',
      width: 118,
      ellipsis: true,
      render: (value: string) => renderColumnContent(value || '-'),
    },
    {
      title: '端口',
      dataIndex: 'port',
      key: 'port',
      width: 72,
      ellipsis: true,
      render: (value: string) => value || '-',
    },
    {
      title: 'URL',
      dataIndex: 'url',
      key: 'url',
      width: 240,
      ellipsis: true,
      render: (value: string) => (value && value !== '-' ? renderUrlWithButton(value) : '-'),
    },
    {
      title: '测活',
      dataIndex: 'alive_status',
      key: 'alive_status',
      width: 120,
      ellipsis: true,
      render: (value: string) => renderColumnContent(value || '-'),
    },
  ];

  const stageIconMap: Record<string, React.ReactNode> = {
    domain: <GlobalOutlined />,
    subdomain_result: <ClusterOutlined />,
    ip: <CloudServerOutlined />,
    port_scan_result: <ApiOutlined />,
    url: <LinkOutlined />,
    alive_url: <CheckCircleOutlined />,
  };

  return (
    <div
      style={{
        flex: 1,
        minHeight: 0,
        display: 'flex',
        flexDirection: 'column',
        gap: 12,
      }}
    >
      <div style={{ ...surfaceStyle, gap: 8, flex: 1, overflow: 'hidden' }}>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center' }}>
          <Tag color="cyan">资产 {totalAssetCount}</Tag>
          <Tag color="blue">链路行 {rowTotal}</Tag>
          <Tag color="gold">测活 {aliveCount}</Tag>
        </div>
        <div style={tableContainerStyle} className="flex-table-container">
          <YokanVirtualTable
            className="yokan-flex-table"
            columns={columns}
            dataSource={data.rows}
            loading={loading}
            rowKey={(record: any) => record.key}
            size="small"
            pagination={{
              current: page,
              pageSize,
              total: rowTotal,
              showSizeChanger: true,
              pageSizeOptions: ['20', '30', '50', '100'],
              onChange: (nextPage, nextPageSize) => onPageChange(nextPage, nextPageSize || pageSize),
              showTotal: (total) => `共 ${total} 条`,
            }}
            tableLayout="fixed"
            locale={{
              emptyText: (
                <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="暂无可展示的资产链路" />
              ),
            }}
          />
        </div>
      </div>

      {(data.stageCards.length > 0 || data.clusters.length > 0) && (
        <details
          style={{
            ...surfaceStyle,
            gap: 12,
            flex: '0 0 auto',
            overflow: 'visible',
          }}
        >
          <summary
            style={{
              cursor: 'pointer',
              listStyle: 'none',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 8,
              fontSize: 13,
              fontWeight: 600,
            }}
          >
            <span>补充信息</span>
            <span style={{ fontSize: 11, color: 'var(--settlement-muted)' }}>
              阶段 {data.stageCards.length} / 聚合 {data.clusters.length}
            </span>
          </summary>

          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))',
              gap: 12,
              marginTop: 10,
            }}
          >
            <div style={{ ...surfaceStyle, gap: 8 }}>
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: 8,
                  color: 'var(--settlement-muted)',
                  fontSize: 12,
                }}
              >
                <span>采集阶段</span>
                <span>{data.stageCards.length}</span>
              </div>
              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(auto-fit, minmax(160px, 1fr))',
                  gap: 8,
                }}
              >
                {data.stageCards.map((stage) => {
                  const sourceData = allDataPools[stage.importKey] || [];
                  return (
                    <div
                      key={stage.key}
                      style={{
                        minWidth: 0,
                        display: 'flex',
                        flexDirection: 'column',
                        gap: 8,
                        padding: 9,
                        borderRadius: 9,
                        border: '1px solid var(--settlement-line)',
                        background: 'var(--settlement-subtle)',
                      }}
                    >
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                        <span style={{ color: stage.accent, display: 'inline-flex' }}>
                          {stageIconMap[stage.key]}
                        </span>
                        <TypoText style={{ fontSize: 12, fontWeight: 600, flex: 1, color: 'var(--settlement-text)' }}>{stage.label}</TypoText>
                        <span
                          style={{
                            fontSize: 12,
                            fontFamily: 'var(--font-geist-mono)',
                            color: 'var(--settlement-text)',
                          }}
                        >
                          {stage.count}
                        </span>
                      </div>
                      <div
                        style={{
                          minHeight: 42,
                          display: 'flex',
                          flexDirection: 'column',
                          gap: 4,
                        }}
                      >
                        {stage.samples.length > 0 ? (
                          stage.samples.slice(0, 2).map((sample) => (
                            <TypoText
                              key={`${stage.key}-${sample}`}
                              style={{ fontSize: 11, lineHeight: 1.4, wordBreak: 'break-all', color: 'var(--settlement-text)' }}
                            >
                              {sample}
                            </TypoText>
                          ))
                        ) : (
                          <TypoText style={{ fontSize: 11, color: 'var(--settlement-muted)' }}>
                            暂无样本
                          </TypoText>
                        )}
                      </div>
                      <Button
                        size="small"
                        icon={<ImportOutlined />}
                        loading={importingAsset === stage.importKey}
                        disabled={stage.count === 0 && sourceData.length === 0}
                        onClick={() => onImportAsset(stage.importKey)}
                      >
                        导入
                      </Button>
                    </div>
                  );
                })}
              </div>
            </div>

            <div style={{ ...surfaceStyle, gap: 8 }}>
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: 8,
                }}
              >
                <TypoText style={{ fontSize: 12, color: 'var(--settlement-muted)' }}>根域聚合</TypoText>
                <Tag color="cyan">{data.clusters.length}</Tag>
              </div>
              <div style={{ minHeight: 0, maxHeight: 320, overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: 8 }}>
                {data.clusters.length > 0 ? (
                  data.clusters.map((cluster) => (
                    <div
                      key={cluster.key}
                      style={{
                        display: 'flex',
                        flexDirection: 'column',
                        gap: 8,
                        padding: 9,
                        borderRadius: 9,
                        border: '1px solid var(--settlement-line)',
                        background: 'var(--settlement-subtle)',
                      }}
                    >
                      <div
                        style={{
                          display: 'flex',
                          alignItems: 'flex-start',
                          justifyContent: 'space-between',
                          gap: 10,
                        }}
                      >
                        <div style={{ minWidth: 0 }}>
                          <TypoText
                            style={{
                              fontWeight: 600,
                              display: 'block',
                              wordBreak: 'break-all',
                            }}
                          >
                            {cluster.title}
                          </TypoText>
                          <TypoText type="secondary" style={{ fontSize: 11 }}>
                            {cluster.clusterType === 'ip' ? '孤立 IP 聚类' : '根域资产簇'}
                          </TypoText>
                        </div>
                        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                          <Tag color="blue">URL {cluster.urlCount}</Tag>
                          <Tag color="green">IP {cluster.ipCount}</Tag>
                        </div>
                      </div>

                      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0, 1fr))', gap: 6 }}>
                        <div>
                          <TypoText style={{ fontSize: 11, color: 'var(--settlement-muted)' }}>主域 / 子域</TypoText>
                          <TypoText style={{ display: 'block', fontSize: 12, wordBreak: 'break-all' }}>
                            {[...cluster.domains, ...cluster.subdomains].slice(0, 4).join(' / ') || '-'}
                          </TypoText>
                        </div>
                        <div>
                          <TypoText style={{ fontSize: 11, color: 'var(--settlement-muted)' }}>IP / 端口</TypoText>
                          <TypoText style={{ display: 'block', fontSize: 12, wordBreak: 'break-all' }}>
                            {[...cluster.ips, ...cluster.ports].slice(0, 4).join(' / ') || '-'}
                          </TypoText>
                        </div>
                      </div>

                      {cluster.evidence.length > 0 ? (
                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                          {cluster.evidence.slice(0, 6).map((item) => (
                            <Tag key={`${cluster.key}-${item}`}>{item}</Tag>
                          ))}
                        </div>
                      ) : null}
                    </div>
                  ))
                ) : (
                  <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="暂无根域聚合数据" />
                )}
              </div>
            </div>
          </div>
        </details>
      )}
    </div>
  );
}
