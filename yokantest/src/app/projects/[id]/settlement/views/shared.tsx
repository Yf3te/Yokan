import React from 'react';
import { Button, Tooltip } from 'antd';
import { ArrowRightOutlined } from '@ant-design/icons';

export const tableContainerStyle: React.CSSProperties = {
  minWidth: '100%',
  minHeight: 0,
  overflowX: 'visible',
  overflowY: 'hidden',
  display: 'flex',
  flexDirection: 'column',
  flex: 1,
};

const tooltipContentStyle: React.CSSProperties = {
  maxWidth: '600px',
  wordBreak: 'break-all',
};

export const renderColumnContent = (text: any) => (
  <Tooltip title={<div style={tooltipContentStyle}>{text}</div>} placement="topLeft">
    <span
      style={{
        whiteSpace: 'nowrap',
        overflow: 'hidden',
        textOverflow: 'ellipsis',
        display: 'block',
      }}
    >
      {text}
    </span>
  </Tooltip>
);

export const renderUrlWithButton = (url: string) => (
  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
    <Tooltip title={<div style={tooltipContentStyle}>{url}</div>} placement="topLeft">
      <a
        href={url}
        target="_blank"
        rel="noopener noreferrer"
        className="settlement-link"
        style={{
          whiteSpace: 'nowrap',
          overflow: 'hidden',
          textOverflow: 'ellipsis',
          flex: 1,
        }}
      >
        {url}
      </a>
    </Tooltip>
    <Button
      type="text"
      size="small"
      icon={<ArrowRightOutlined />}
      onClick={() => window.open(url, '_blank')}
      style={{ marginLeft: 8 }}
    />
  </div>
);
