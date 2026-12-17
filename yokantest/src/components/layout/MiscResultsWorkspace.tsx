'use client';

import React, { createContext, useContext, useState } from 'react';
import { Button, Drawer } from 'antd';
import { SettingOutlined } from '@ant-design/icons';

import { AppPageShell } from './AppPageShell';

interface MiscResultsWorkspaceProps {
  title: React.ReactNode;
  meta?: React.ReactNode;
  badges?: React.ReactNode;
  actions?: React.ReactNode;
  config?: React.ReactNode;
  configTitle?: React.ReactNode;
  configWidth?: number | string;
  configButtonLabel?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
  bodyClassName?: string;
  drawerClassName?: string;
}

function joinClassNames(...values: Array<string | undefined | false>) {
  return values.filter(Boolean).join(' ');
}

interface MiscConfigContextValue {
  hasConfig: boolean;
  openConfig: () => void;
  configButtonLabel: React.ReactNode;
}

const MiscConfigContext = createContext<MiscConfigContextValue | null>(null);

interface MiscConfigButtonProps {
  children?: React.ReactNode;
  className?: string;
  size?: 'small' | 'middle' | 'large';
}

export function MiscConfigButton({
  children,
  className,
  size = 'small',
}: MiscConfigButtonProps) {
  const context = useContext(MiscConfigContext);
  if (!context?.hasConfig) return null;

  return (
    <Button
      size={size}
      icon={<SettingOutlined />}
      onClick={context.openConfig}
      className={joinClassNames(
        'misc-action-button misc-fileleak-button misc-config-open-button',
        className
      )}
    >
      {children ?? context.configButtonLabel}
    </Button>
  );
}

export function MiscResultsWorkspace({
  title,
  meta,
  badges,
  actions,
  config,
  configTitle = '配置',
  configWidth = 420,
  configButtonLabel = '配置',
  children,
  className,
  bodyClassName,
  drawerClassName,
}: MiscResultsWorkspaceProps) {
  const [configOpen, setConfigOpen] = useState(false);
  const configContextValue: MiscConfigContextValue = {
    hasConfig: Boolean(config),
    openConfig: () => setConfigOpen(true),
    configButtonLabel,
  };

  return (
    <MiscConfigContext.Provider value={configContextValue}>
      <AppPageShell
        title={title}
        meta={meta}
        badges={badges}
        actions={actions || undefined}
        bodyClassName={joinClassNames('misc-results-workspace-body', bodyClassName)}
      >
        <div className={joinClassNames('app-page-fill misc-results-workspace', className)}>
          {children}
        </div>
        {config ? (
          <Drawer
            title={configTitle}
            open={configOpen}
            onClose={() => setConfigOpen(false)}
            width={configWidth}
            destroyOnClose={false}
            className={joinClassNames('misc-config-drawer', drawerClassName)}
            rootClassName="misc-config-drawer-root"
            styles={{
              body: {
                padding: 16,
                display: 'flex',
                flexDirection: 'column',
                minHeight: 0,
              },
            }}
          >
            <div className="misc-config-drawer-body">{config}</div>
          </Drawer>
        ) : null}
      </AppPageShell>
    </MiscConfigContext.Provider>
  );
}
