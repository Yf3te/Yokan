'use client';

import React from 'react';

import { AppPageShell } from '@/components/layout/AppPageShell';

import SimpleToolsManager from './components/SimpleToolsManager';

export default function ToolsPage() {
  return (
    <AppPageShell title="工具管理">
      <div className="app-page-fill">
        <SimpleToolsManager />
      </div>
    </AppPageShell>
  );
}
