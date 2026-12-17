'use client';

export interface MiscToolEntry {
  key: string;
  name: string;
  color: string;
  path: string;
  aliases?: string[];
}

export type MiscRouteKind = 'misc-overview' | 'misc-detail' | 'misc-detail-alias';

const MISC_TOOL_ACCENT = '#0f62fe';

export const miscToolOverviewEntry: MiscToolEntry = {
  key: 'misc-tools',
  name: '杂项工具',
  color: MISC_TOOL_ACCENT,
  path: '/misc-tools',
};

export const miscToolEntries: MiscToolEntry[] = [
  { key: 'port-scan', name: '端口扫描', color: MISC_TOOL_ACCENT, path: '/misc-tools/port-scan' },
  { key: 'file-leak', name: '文件泄露', color: MISC_TOOL_ACCENT, path: '/misc-tools/file-leak', aliases: ['/file-leak'] },
  { key: 'app-collector', name: '小程序与应用', color: MISC_TOOL_ACCENT, path: '/misc-tools/app-collector' },
  { key: 'swagger', name: 'Swagger', color: MISC_TOOL_ACCENT, path: '/misc-tools/swagger' },
  { key: 'host-collision', name: 'Host 碰撞', color: MISC_TOOL_ACCENT, path: '/misc-tools/host-collision' },
  { key: 'github-leak', name: 'GitHub 泄露', color: MISC_TOOL_ACCENT, path: '/misc-tools/github-leak' },
  { key: 'single-target', name: '水洞模块', color: MISC_TOOL_ACCENT, path: '/misc-tools/single-target' },
  { key: 'subsidiary-query', name: '子公司查询', color: MISC_TOOL_ACCENT, path: '/misc-tools/subsidiary-query' },
  {
    key: 'text-processing',
    name: '文本处理',
    color: MISC_TOOL_ACCENT,
    path: '/misc-tools/text-compare',
    aliases: ['/misc-tools/text-dedup', '/misc-tools/regex-extract', '/text-compare'],
  },
  { key: 'brute-force', name: '密码爆破', color: MISC_TOOL_ACCENT, path: '/misc-tools/brute-force' },
  { key: 'icp-query', name: 'ICP备案', color: MISC_TOOL_ACCENT, path: '/misc-tools/icp-query' },
  { key: 'subdomain-query', name: '子域名查询', color: MISC_TOOL_ACCENT, path: '/misc-tools/subdomain-query' },
];

export const miscToolNavEntries: MiscToolEntry[] = [miscToolOverviewEntry, ...miscToolEntries];

export function matchesMiscToolEntry(pathname: string | null | undefined, entry: MiscToolEntry) {
  if (!pathname) return false;

  if (entry.key === 'misc-tools') {
    return pathname === entry.path;
  }

  if (pathname === entry.path || pathname.startsWith(`${entry.path}/`)) {
    return true;
  }

  return (entry.aliases || []).some((alias) => pathname === alias || pathname.startsWith(`${alias}/`));
}

export function isMiscToolPath(pathname: string | null | undefined) {
  return getMiscRouteKind(pathname) !== null;
}

export function getActiveMiscToolKey(pathname: string | null | undefined) {
  const matched = miscToolNavEntries.find((entry) => matchesMiscToolEntry(pathname, entry));
  return matched?.key || null;
}

export function getMiscRouteKind(pathname: string | null | undefined): MiscRouteKind | null {
  if (!pathname) return null;
  if (pathname === miscToolOverviewEntry.path) {
    return 'misc-overview';
  }

  for (const entry of miscToolEntries) {
    if (pathname === entry.path || pathname.startsWith(`${entry.path}/`)) {
      return 'misc-detail';
    }

    if ((entry.aliases || []).some((alias) => pathname === alias || pathname.startsWith(`${alias}/`))) {
      return 'misc-detail-alias';
    }
  }

  return null;
}
