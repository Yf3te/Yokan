import React from 'react';
import { Input, Select, Tag, Tooltip } from 'antd';

import YokanVirtualTable from '@/components/YokanVirtualTable';

import { formatFileSize, getFileLeakDedupKey } from '../utils';
import { tableContainerStyle } from './shared';

interface FileLeakViewProps {
  data: any[];
  keyword: string;
  sortKey: 'url' | 'size' | 'status' | 'risk' | 'source' | 'path';
  sortOrder: 'asc' | 'desc';
  onKeywordChange: (value: string) => void;
  onSearch: (value: string) => void;
  onSortKeyChange: (value: 'url' | 'size' | 'status' | 'risk' | 'source' | 'path') => void;
  onSortOrderChange: (value: 'asc' | 'desc') => void;
}

export function FileLeakView({
  data,
  keyword,
  sortKey,
  sortOrder,
  onKeywordChange,
  onSearch,
  onSortKeyChange,
  onSortOrderChange,
}: FileLeakViewProps) {
  const columns = [
    {
      title: '完整URL',
      dataIndex: 'full_url',
      key: 'full_url',
      width: 320,
      ellipsis: true,
      render: (url: string, record: any) => {
        const displayUrl = url || record.display_path || record.file_path || '';
        return (
          <Tooltip title={displayUrl} placement="topLeft">
            <a
              href={displayUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="settlement-link"
              style={{
                whiteSpace: 'nowrap',
                overflow: 'hidden',
                textOverflow: 'ellipsis',
                display: 'block',
                maxWidth: 300,
                fontFamily: 'monospace',
                fontSize: 12,
              }}
            >
              {displayUrl}
            </a>
          </Tooltip>
        );
      },
    },
    {
      title: 'AI分析',
      dataIndex: 'ai_comment',
      key: 'ai_comment',
      width: 140,
      ellipsis: true,
      render: (comment: string) =>
        comment ? (
          <Tooltip title={comment} placement="topLeft">
            <span style={{ fontSize: 12, color: 'var(--settlement-muted)' }}>
              {comment.length > 30 ? `${comment.slice(0, 30)}...` : comment}
            </span>
          </Tooltip>
        ) : (
          <span style={{ color: 'var(--settlement-muted)' }}>-</span>
        ),
    },
    {
      title: '来源',
      dataIndex: 'source',
      key: 'source',
      width: 78,
      render: (source: string) =>
        source ? (
          <Tag color="blue" style={{ fontSize: 11 }}>
            {source}
          </Tag>
        ) : (
          <span style={{ color: 'var(--settlement-muted)' }}>-</span>
        ),
    },
    {
      title: '状态码',
      dataIndex: 'status_code',
      key: 'status_code',
      width: 72,
      render: (code: number) => {
        if (!code) return <span style={{ color: 'var(--settlement-muted)' }}>-</span>;
        const color = code === 200 ? 'green' : code === 403 ? 'gold' : code >= 400 ? 'orange' : 'default';
        return (
          <Tag color={color} style={{ fontWeight: 'bold', fontSize: 11 }}>
            {code}
          </Tag>
        );
      },
    },
    {
      title: '长度',
      dataIndex: 'content_size',
      key: 'content_size',
      width: 72,
      render: (size: number) =>
        !size || size <= 0 ? (
          <span style={{ color: 'var(--settlement-muted)' }}>-</span>
        ) : (
          <span style={{ fontSize: 12, color: 'var(--settlement-muted)' }}>{formatFileSize(size)}</span>
        ),
    },
    {
      title: '风险',
      dataIndex: 'ai_risk_level',
      key: 'ai_risk_level',
      width: 72,
      render: (level: string) => {
        if (!level) return <span style={{ color: 'var(--settlement-muted)' }}>-</span>;
        const config: Record<string, { color: string; text: string }> = {
          critical: { color: 'red', text: '严重' },
          high: { color: 'orange', text: '高' },
          medium: { color: 'gold', text: '中' },
          low: { color: 'green', text: '低' },
          info: { color: 'blue', text: '信息' },
        };
        const item = config[level.toLowerCase()] || { color: 'default', text: level };
        return (
          <Tag color={item.color} style={{ fontSize: 11, fontWeight: 'bold' }}>
            {item.text}
          </Tag>
        );
      },
    },
    {
      title: '链接',
      key: 'action',
      width: 42,
      render: (_: any, record: any) => {
        const url = record.full_url || record.display_path || '';
        return url ? (
          <a href={url} target="_blank" rel="noopener noreferrer" style={{ fontSize: 14 }}>
            🔗
          </a>
        ) : null;
      },
    },
  ];

  return (
    <div style={{ flex: 1, minHeight: 0, display: 'flex', flexDirection: 'column', gap: 12 }}>
      <div style={{ display: 'flex', gap: 12, alignItems: 'center', flexWrap: 'wrap' }}>
        <Input.Search
          placeholder="筛选URL..."
          value={keyword}
          onChange={(e) => onKeywordChange(e.target.value)}
          onSearch={onSearch}
          style={{ width: 320 }}
        />
        <Select value={sortKey} onChange={onSortKeyChange} style={{ width: 200 }}>
          <Select.Option value="url">按 URL 排序</Select.Option>
          <Select.Option value="path">按 路径 排序</Select.Option>
          <Select.Option value="size">按 响应长度 排序</Select.Option>
          <Select.Option value="status">按 状态码 排序</Select.Option>
          <Select.Option value="risk">按 风险等级 排序</Select.Option>
          <Select.Option value="source">按 来源 排序</Select.Option>
        </Select>
        <Select value={sortOrder} onChange={onSortOrderChange} style={{ width: 120 }}>
          <Select.Option value="asc">升序</Select.Option>
          <Select.Option value="desc">降序</Select.Option>
        </Select>
      </div>

      <div style={tableContainerStyle} className="flex-table-container">
        <YokanVirtualTable
          className="yokan-flex-table"
          columns={columns}
          dataSource={data}
          rowKey={(record) => `${getFileLeakDedupKey(record)}-${record.severity || record.source || record.matched_at || ''}`}
          size="small"
          pagination={{
            defaultPageSize: 100,
            showSizeChanger: true,
            pageSizeOptions: ['50', '100', '200', '500'],
            showTotal: (total) => `共 ${total} 条`,
          }}
          tableLayout="fixed"
        />
      </div>
    </div>
  );
}
