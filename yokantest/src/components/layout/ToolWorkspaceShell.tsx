'use client';

import React from 'react';

import { AppPageShell } from './AppPageShell';

interface ToolWorkspaceShellProps {
  title: React.ReactNode;
  meta?: React.ReactNode;
  badges?: React.ReactNode;
  actions?: React.ReactNode;
  sidebar: React.ReactNode;
  children: React.ReactNode;
  sidebarWidth?: number | string;
  sidebarClassName?: string;
  mainClassName?: string;
}

function joinClassNames(...values: Array<string | undefined | false>) {
  return values.filter(Boolean).join(' ');
}

export function ToolWorkspaceShell({
  title,
  meta,
  badges,
  actions,
  sidebar,
  children,
  sidebarWidth = 280,
  sidebarClassName,
  mainClassName,
}: ToolWorkspaceShellProps) {
  return (
    <AppPageShell title={title} meta={meta} badges={badges} actions={actions} bodyClassName="tool-workspace-body">
      <div className="tool-workspace-split">
        <aside className={joinClassNames('tool-workspace-sidebar', sidebarClassName)} style={{ width: sidebarWidth }}>
          {sidebar}
        </aside>
        <section className={joinClassNames('tool-workspace-main', mainClassName)}>{children}</section>
      </div>
    </AppPageShell>
  );
}
