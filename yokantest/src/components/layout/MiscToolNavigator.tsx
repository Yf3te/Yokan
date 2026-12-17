'use client';

import React from 'react';
import { usePathname, useRouter } from 'next/navigation';

import {
  getActiveMiscToolKey,
  miscToolNavEntries,
} from './miscToolRegistry';

export function MiscToolNavigator() {
  const router = useRouter();
  const pathname = usePathname();
  const activeKey = getActiveMiscToolKey(pathname);

  return (
    <nav className="misc-tool-nav" aria-label="杂项工具导航">
      <div className="misc-tool-nav-list">
        {miscToolNavEntries.map((entry) => {
          const active = entry.key === activeKey;

          return (
            <button
              key={entry.key}
              type="button"
              className={active ? 'misc-tool-nav-item active' : 'misc-tool-nav-item'}
              aria-current={active ? 'page' : undefined}
              onClick={() => router.push(entry.path)}
            >
              <span className="misc-tool-nav-copy">
                <span className="misc-tool-nav-label">{entry.name}</span>
              </span>
            </button>
          );
        })}
      </div>
    </nav>
  );
}
