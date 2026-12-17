import React from 'react';
import { Tag, Tooltip } from 'antd';

import YokanVirtualTable from '@/components/YokanVirtualTable';

import { normalizeFingerprintRecord } from '../utils';
import { renderColumnContent, tableContainerStyle } from './shared';

interface FingerprintViewProps {
  data: any[];
}

export function FingerprintView({ data }: FingerprintViewProps) {
  const columns = [
    {
      title: '目标',
      dataIndex: 'target',
      key: 'target',
      width: 190,
      ellipsis: true,
      sorter: (a: any, b: any) => (a.target || '').localeCompare(b.target || ''),
      render: (value: string) => renderColumnContent(value),
    },
    {
      title: 'Title',
      dataIndex: 'title',
      key: 'title',
      width: 130,
      ellipsis: true,
      sorter: (a: any, b: any) => (a.title || '').localeCompare(b.title || ''),
      render: (value: string) => renderColumnContent(value),
    },
    {
      title: '状态码',
      dataIndex: 'status_code',
      key: 'status_code',
      width: 64,
      sorter: (a: any, b: any) => (a.status_code || 0) - (b.status_code || 0),
      render: (code: number) => <Tag color={code >= 400 ? 'orange' : 'green'}>{code}</Tag>,
    },
    {
      title: '长度',
      dataIndex: 'content_length',
      key: 'content_length',
      width: 64,
      sorter: (a: any, b: any) => (a.content_length || 0) - (b.content_length || 0),
      render: (size: number) => {
        if (!size || size <= 0) return '-';
        if (size < 1024) return `${size}`;
        if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)}K`;
        return `${(size / 1024 / 1024).toFixed(1)}M`;
      },
    },
    {
      title: '指纹',
      dataIndex: 'fingerprint',
      key: 'fingerprint',
      width: 150,
      ellipsis: true,
      sorter: (a: any, b: any) => (a.fingerprint || '').localeCompare(b.fingerprint || ''),
      render: (fingerprint: string) => {
        const tags = (fingerprint || '').split(',').filter((item) => item.trim());
        return (
          <Tooltip
            title={(fingerprint || '')
              .split(',')
              .map((item, index) => item.trim() && (
                <Tag key={`${item}-${index}`} color="blue">
                  {item.trim()}
                </Tag>
              ))}
            placement="topLeft"
          >
            <div style={{ display: 'flex', gap: 3, flexWrap: 'nowrap', overflow: 'hidden', maxWidth: 150 }}>
              {tags.slice(0, 2).map((item, index) =>
                item.trim() ? (
                  <Tag key={`${item}-${index}`} color="blue" style={{ maxWidth: 58, overflow: 'hidden', textOverflow: 'ellipsis', padding: '0 5px', lineHeight: '16px' }}>
                    {item.trim()}
                  </Tag>
                ) : null
              )}
              {tags.length > 2 && <Tag color="default" style={{ padding: '0 5px', lineHeight: '16px' }}>+{tags.length - 2}</Tag>}
            </div>
          </Tooltip>
        );
      },
    },
    {
      title: '服务',
      dataIndex: 'service',
      key: 'service',
      width: 72,
      ellipsis: true,
      sorter: (a: any, b: any) => (a.service || '').localeCompare(b.service || ''),
      render: (service: string) =>
        service ? (
          <Tooltip title={service}>
            <Tag color="geekblue" style={{ maxWidth: 56, overflow: 'hidden', textOverflow: 'ellipsis', display: 'inline-block' }}>
              {service}
            </Tag>
          </Tooltip>
        ) : (
          '-'
        ),
    },
  ];

  return (
    <div style={tableContainerStyle} className="flex-table-container">
      <YokanVirtualTable
        className="yokan-flex-table"
        columns={columns}
        dataSource={data.map((item: any, idx: number) => normalizeFingerprintRecord(item, idx))}
        rowKey={(record: any) => `fp-${record.id || record.target || record.url || record.name || JSON.stringify(record).slice(0, 80)}`}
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
