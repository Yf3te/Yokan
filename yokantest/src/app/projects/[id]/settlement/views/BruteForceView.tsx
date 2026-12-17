import React from 'react';
import { Tag } from 'antd';

import YokanVirtualTable from '@/components/YokanVirtualTable';

import { renderColumnContent, tableContainerStyle } from './shared';

interface BruteForceViewProps {
  data: any[];
}

export function BruteForceView({ data }: BruteForceViewProps) {
  const columns = [
    {
      title: 'IP',
      dataIndex: 'ip',
      key: 'ip',
      width: 130,
      ellipsis: true,
      render: (value: string) => renderColumnContent(value),
    },
    { title: '端口', dataIndex: 'port', key: 'port', width: 70 },
    {
      title: '服务',
      dataIndex: 'service',
      key: 'service',
      width: 100,
      render: (value: string) => <Tag color="blue">{value}</Tag>,
    },
    {
      title: '用户名',
      dataIndex: 'username',
      key: 'username',
      width: 110,
      ellipsis: true,
      render: (value: string) => renderColumnContent(value),
    },
    {
      title: '密码',
      dataIndex: 'password',
      key: 'password',
      width: 110,
      ellipsis: true,
      render: (value: string) => renderColumnContent(value),
    },
    {
      title: 'Banner',
      dataIndex: 'banner',
      key: 'banner',
      width: 140,
      ellipsis: true,
      render: (value: string) => (value ? renderColumnContent(value) : '-'),
    },
    {
      title: '命令执行',
      dataIndex: 'cmd_exec',
      key: 'cmd_exec',
      width: 160,
      ellipsis: true,
      render: (value: string) => (value ? renderColumnContent(value) : '-'),
    },
    {
      title: '时间',
      dataIndex: 'timestamp',
      key: 'timestamp',
      width: 140,
      ellipsis: true,
      render: (value: string) => (value ? new Date(value).toLocaleString() : '-'),
    },
  ];

  return (
    <div style={tableContainerStyle} className="flex-table-container">
      <YokanVirtualTable
        className="yokan-flex-table"
        columns={columns}
        dataSource={data.map((item: any, idx: number) => ({ ...item, id: item.id || idx }))}
        rowKey={(record: any) => `brute-${record.id || record.ip || ''}-${record.port || ''}-${record.service || ''}-${record.username || record.account || ''}`}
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
