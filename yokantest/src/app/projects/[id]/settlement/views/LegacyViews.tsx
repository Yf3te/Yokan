import React from 'react';
import { ApiOutlined, CloudServerOutlined, ClusterOutlined, FileTextOutlined, GlobalOutlined, ImportOutlined, LinkOutlined } from '@ant-design/icons';
import { Button, Empty, Table, Tag } from 'antd';

import YokanVirtualTable from '@/components/YokanVirtualTable';

import type { SettlementDataPool, SettlementLegacyViewKey } from '../types';
import { getDNSMappingData } from '../utils';
import { renderColumnContent, renderUrlWithButton, tableContainerStyle } from './shared';

interface LegacyViewsProps {
  view: SettlementLegacyViewKey;
  allDataPools: SettlementDataPool;
  importingAsset: string | null;
  onImportAsset: (assetKey: string, data: any[]) => void;
}

export function renderLegacySettlementView({
  view,
  allDataPools,
  importingAsset,
  onImportAsset,
}: LegacyViewsProps) {
  if (view === 'alive_url_result') {
    const columns = [
      { title: 'URL', dataIndex: 'url', key: 'url', width: 280, ellipsis: true, render: (url: string) => renderUrlWithButton(url) },
      {
        title: '状态码',
        dataIndex: 'status_code',
        key: 'status_code',
        width: 72,
        render: (code: number) => {
          let color = 'default';
          if (code >= 200 && code < 300) color = 'green';
          else if (code >= 300 && code < 400) color = 'blue';
          else if (code >= 400 && code < 500) color = 'orange';
          else if (code >= 500) color = 'red';
          return <Tag color={color}>{code}</Tag>;
        },
      },
      { title: 'Title', dataIndex: 'title', key: 'title', width: 160, ellipsis: true, render: (text: string) => renderColumnContent(text || '-') },
      {
        title: '响应长度',
        dataIndex: 'content_length',
        key: 'content_length',
        width: 88,
        render: (size: number) => {
          if (!size || size <= 0) return '-';
          if (size < 1024) return `${size} B`;
          if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KB`;
          return `${(size / 1024 / 1024).toFixed(1)} MB`;
        },
      },
      { title: '响应时间', dataIndex: 'response_time', key: 'response_time', width: 80, render: (time: number) => (time ? `${time}ms` : '-') },
      { title: '重定向', dataIndex: 'redirect_url', key: 'redirect_url', width: 120, ellipsis: true, render: (url: string) => (url ? renderColumnContent(url) : '-') },
    ];

    return (
      <div style={tableContainerStyle}>
        <YokanVirtualTable
          className="yokan-flex-table"
          columns={columns}
          dataSource={(allDataPools.alive_url || []).map((item: any, idx: number) => ({ ...item, id: item.id || idx }))}
          rowKey={(record: any) => `alive-${record.id || record.url || record.value || record.ip || JSON.stringify(record).slice(0, 80)}`}
          size="small"
          pagination={{
            defaultPageSize: 50,
            showSizeChanger: true,
            pageSizeOptions: ['20', '50', '100', '200'],
            showTotal: (total) => `共 ${total} 条`,
          }}
          tableLayout="fixed"
        />
      </div>
    );
  }

  if (view === 'dns_mapping') {
    const dnsItems = getDNSMappingData(allDataPools);
    const dnsColumns = [
      { title: '域名', dataIndex: 'domain', width: 280, ellipsis: true },
      { title: 'IP', dataIndex: 'ip', width: 140 },
      { title: '是否CDN', dataIndex: 'is_cdn', width: 90, render: (value: boolean) => (value ? <Tag color="orange">CDN</Tag> : <Tag color="green">直连</Tag>) },
      { title: 'CDN厂商', dataIndex: 'cdn_vendor', width: 120, ellipsis: true, render: (value: string) => value || '-' },
      { title: '全部IP', dataIndex: 'all_ips', ellipsis: true, render: (ips: string[]) => (Array.isArray(ips) ? ips.join(', ') : '-') },
    ];
    return (
      <div style={tableContainerStyle}>
        <Table
          dataSource={dnsItems}
          rowKey={(record: any) => `${record.domain || 'dns'}-${record.ip || record.cname || record.cdn_vendor || JSON.stringify(record).slice(0, 80)}`}
          size="small"
          columns={dnsColumns}
          pagination={{
            defaultPageSize: 50,
            showSizeChanger: true,
            pageSizeOptions: ['20', '50', '100', '200'],
            showTotal: (total) => `共 ${total} 条`,
          }}
          tableLayout="fixed"
        />
      </div>
    );
  }

  const assetTypes = {
    initial_input: { label: '初始输入', icon: <FileTextOutlined /> },
    domain: { label: '主域名', icon: <GlobalOutlined /> },
    ip: { label: 'IP地址', icon: <CloudServerOutlined /> },
    subdomain_result: { label: '子域名', icon: <ClusterOutlined /> },
    port_scan_result: { label: '端口扫描', icon: <ApiOutlined /> },
    url: { label: 'URL列表', icon: <LinkOutlined /> },
  };

  return (
    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: 12 }}>
      {Object.entries(assetTypes).map(([key, { label, icon }]) => {
        const data = allDataPools[key] || [];
        return (
          <div
            key={key}
            style={{
              minWidth: 0,
              width: '100%',
              borderRadius: 8,
              display: 'flex',
              flexDirection: 'column',
              overflow: 'hidden',
              minHeight: 0,
              border: '1px solid rgba(148, 163, 184, 0.12)',
            }}
          >
            <div
              style={{
                padding: 12,
                display: 'flex',
                alignItems: 'center',
                gap: 8,
                fontWeight: 'bold',
              }}
            >
              {icon} {label}
              <Tag style={{ marginLeft: 'auto', marginRight: 4 }}>{data.length}</Tag>
              <Button
                size="small"
                type="primary"
                icon={<ImportOutlined />}
                loading={importingAsset === key}
                disabled={data.length === 0}
                onClick={() => onImportAsset(key, data)}
              >
                导入
              </Button>
            </div>
            <div
              style={{
                flex: 1,
                overflowY: 'auto',
                padding: 8,
                display: 'flex',
                flexDirection: 'column',
                gap: 8,
              }}
            >
              {data.map((item: any, index: number) => {
                let displayValue = '';
                if (key === 'ip') displayValue = item.domain ? `${item.domain} → ${item.ip}` : item.ip || item.value || '';
                else if (key === 'domain') displayValue = item.domain || item.value || item.subdomain;
                else if (key === 'subdomain_result') displayValue = item.subdomain || item.value || item.domain;
                else if (key === 'port_scan_result') displayValue = item.ip && item.port ? `${item.ip}:${item.port}` : item.ip || item.value || item.url;
                else if (key === 'url') displayValue = item.url || item.value;
                else displayValue = item.value || item.subdomain || item.domain || item.ip || item.url || `${item.ip}:${item.port}`;

                return (
                  <div
                    key={`${key}-${index}`}
                    style={{
                      padding: 8,
                      borderRadius: 6,
                      fontSize: 13,
                      wordBreak: 'break-all',
                      boxShadow: '0 1px 2px rgba(0,0,0,0.05)',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: 8,
                    }}
                  >
                    <div style={{ flex: 1, minWidth: 0 }}>{displayValue}</div>
                    {item.status_code && (
                      <Tag color={item.status_code >= 400 ? 'orange' : 'green'} style={{ margin: 0, flexShrink: 0 }}>
                        {item.status_code}
                      </Tag>
                    )}
                  </div>
                );
              })}
              {data.length === 0 && <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="暂无数据" />}
            </div>
          </div>
        );
      })}
    </div>
  );
}
