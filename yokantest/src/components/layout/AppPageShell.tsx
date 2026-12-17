'use client';

import React from 'react';
import { usePathname } from 'next/navigation';

import { MiscToolNavigator } from './MiscToolNavigator';
import { getActiveMiscToolKey, getMiscRouteKind } from './miscToolRegistry';

interface AppPageShellProps {
  title: React.ReactNode;
  meta?: React.ReactNode;
  badges?: React.ReactNode;
  actions?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
  bodyClassName?: string;
}

function joinClassNames(...values: Array<string | undefined | false>) {
  return values.filter(Boolean).join(' ');
}

export function AppPageShell({
  title,
  meta,
  badges,
  actions,
  children,
  className,
  bodyClassName,
}: AppPageShellProps) {
  const pathname = usePathname();
  const miscRouteKind = getMiscRouteKind(pathname);
  const activeMiscToolKey = getActiveMiscToolKey(pathname);
  const isMiscRoute = Boolean(miscRouteKind);
  const isMiscOverview = miscRouteKind === 'misc-overview';
  const showMiscToolNav = isMiscRoute;
  const hideDetailHeading =
    miscRouteKind === 'misc-detail' || miscRouteKind === 'misc-detail-alias';
  const showLocalBar = hideDetailHeading && Boolean(badges || actions);
  const showActionHeader = !isMiscOverview && !hideDetailHeading && Boolean(actions);
  const shellClassName = isMiscRoute
    ? joinClassNames(
      'misc-page-shell',
      `misc-page-shell--${miscRouteKind}`,
      activeMiscToolKey ? `misc-page-shell--tool-${activeMiscToolKey}` : undefined
    )
    : undefined;
  const bodyShellClassName = isMiscRoute
    ? joinClassNames('misc-page-body', `misc-page-body--${miscRouteKind}`)
    : undefined;

  return (
    <div className={joinClassNames('app-page-shell', shellClassName, className)}>
      <header className="app-page-header">
        {isMiscOverview ? (
          <div className="app-page-header-main app-page-header-main--nav-only">
            <MiscToolNavigator />
          </div>
        ) : showActionHeader ? (
          <div
            className={joinClassNames(
              'app-page-header-main',
              'app-page-header-main--actions-only'
            )}
          >
            <div className="app-page-actions">{actions}</div>
          </div>
        ) : null}
        {showMiscToolNav && !isMiscOverview ? <MiscToolNavigator /> : null}
      </header>
      <section className={joinClassNames('app-page-body', bodyShellClassName, bodyClassName)}>
        {showLocalBar ? (
          <div className="app-page-localbar">
            {badges ? <div className="app-page-localbar-badges">{badges}</div> : null}
            {actions ? <div className="app-page-localbar-actions">{actions}</div> : null}
          </div>
        ) : null}
        {children}
      </section>
    </div>
  );
}
