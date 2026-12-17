'use client';

import React, { useMemo } from 'react';
import {
  CopyOutlined,
  ExportOutlined,
  EyeInvisibleOutlined,
  FilterOutlined,
  GlobalOutlined,
} from '@ant-design/icons';
import { App, Dropdown } from 'antd';
import type { MenuProps } from 'antd';

import { copyTextToClipboard } from '@/utils/clipboard';
import { getTargetActionInfo } from '@/utils/targetActions';

interface TargetActionTextProps {
  value?: React.ReactNode;
  rawValue?: unknown;
  className?: string;
  mutedClassName?: string;
  onOnlyDomain?: (domain: string) => void;
  onHideDomain?: (domain: string) => void;
}

export default function TargetActionText({
  value,
  rawValue,
  className,
  mutedClassName,
  onOnlyDomain,
  onHideDomain,
}: TargetActionTextProps) {
  const { message } = App.useApp();
  const displayText = String(rawValue ?? value ?? '').trim() || '-';
  const actionInfo = useMemo(() => getTargetActionInfo(displayText), [displayText]);

  if (!actionInfo) {
    return <span className={mutedClassName || className}>{displayText}</span>;
  }

  const copy = async (label: string, text: string) => {
    const ok = await copyTextToClipboard(text);
    ok ? message.success(`${label}已复制`) : message.error(`${label}复制失败`);
  };

  const openTarget = () => {
    if (!actionInfo.visitUrl) {
      message.warning('没有可访问地址');
      return;
    }
    window.open(actionInfo.visitUrl, '_blank', 'noopener,noreferrer');
  };

  const items: MenuProps['items'] = [
    {
      key: 'copy-value',
      icon: <CopyOutlined />,
      label: `复制${actionInfo.copyLabel}`,
      onClick: () => void copy(actionInfo.copyLabel, actionInfo.copyValue),
    },
  ];

  if (actionInfo.visitUrl) {
    items.push({
      key: 'open',
      icon: <ExportOutlined />,
      label: actionInfo.url ? '跳转URL' : '访问目标',
      onClick: openTarget,
    });
  }

  if (actionInfo.domain && actionInfo.copyValue !== actionInfo.domain) {
    items.push({
      key: 'copy-domain',
      icon: <GlobalOutlined />,
      label: '复制域名',
      onClick: () => void copy('域名', actionInfo.domain),
    });
  }

  if (actionInfo.ips.length > 0 && actionInfo.copyValue !== actionInfo.ips[0]) {
    items.push({
      key: 'copy-ip',
      icon: <span className="target-action-ip-icon">IP</span>,
      label: actionInfo.ips.length === 1 ? '复制IP' : `复制IP(${actionInfo.ips.length})`,
      onClick: () => void copy('IP', actionInfo.ips.join('\n')),
    });
  }

  if (actionInfo.domain && (onOnlyDomain || onHideDomain)) {
    items.push({ type: 'divider' });
    if (onOnlyDomain) {
      items.push({
        key: 'only-domain',
        icon: <FilterOutlined />,
        label: '仅看该域名',
        onClick: () => onOnlyDomain(actionInfo.domain),
      });
    }
    if (onHideDomain) {
      items.push({
        key: 'hide-domain',
        icon: <EyeInvisibleOutlined />,
        label: '不看该域名',
        onClick: () => onHideDomain(actionInfo.domain),
      });
    }
  }

  return (
    <Dropdown
      trigger={['click']}
      menu={{ items }}
      overlayClassName="target-action-dropdown"
    >
      <span
        role="button"
        tabIndex={0}
        title={displayText}
        className={`target-action-text ${className || ''}`.trim()}
        onClick={(event) => event.preventDefault()}
        onKeyDown={(event) => {
          if (event.key === 'Enter' || event.key === ' ') {
            event.preventDefault();
          }
        }}
      >
        {displayText}
      </span>
    </Dropdown>
  );
}
