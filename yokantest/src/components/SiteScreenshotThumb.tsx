'use client';

/* eslint-disable @next/next/no-img-element */

import React from 'react';
import { Tooltip } from 'antd';
import {
  getSiteScreenshotError,
  resolveSiteScreenshotUrl,
  SITE_SCREENSHOT_THUMB_SIZE,
} from '@/utils/siteScreenshot';

interface SiteScreenshotThumbProps {
  record: any;
  size?: number;
}

const screenshotFallbackSvg = encodeURIComponent(`
<svg xmlns="http://www.w3.org/2000/svg" width="${SITE_SCREENSHOT_THUMB_SIZE}" height="${SITE_SCREENSHOT_THUMB_SIZE}" viewBox="0 0 ${SITE_SCREENSHOT_THUMB_SIZE} ${SITE_SCREENSHOT_THUMB_SIZE}">
  <rect width="100%" height="100%" fill="#f6f8fb"/>
  <rect x="8" y="8" width="26" height="26" fill="none" stroke="#cfd8e3" stroke-width="2"/>
  <circle cx="15" cy="16" r="2" fill="#cfd8e3"/>
  <path d="M10 31l7-8 5 5 4-4 6 7" fill="none" stroke="#cfd8e3" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
</svg>`);

export function SiteScreenshotThumb({ record, size = SITE_SCREENSHOT_THUMB_SIZE }: SiteScreenshotThumbProps) {
  const screenshotUrl = resolveSiteScreenshotUrl(record);
  const screenshotError = getSiteScreenshotError(record);
  const boxStyle: React.CSSProperties = {
    width: size,
    height: size,
  };

  if (screenshotUrl) {
    return (
      <Tooltip title="点击打开截图">
        <a
          className="site-screenshot-thumb-cell"
          href={screenshotUrl}
          target="_blank"
          rel="noreferrer"
          style={boxStyle}
          onClick={(event) => event.stopPropagation()}
        >
          <img
            src={screenshotUrl}
            alt="站点截图"
            width={size}
            height={size}
            loading="lazy"
            decoding="async"
            referrerPolicy="no-referrer"
            className="site-screenshot-thumb-image"
            style={{
              width: size,
              height: size,
              objectFit: 'cover',
            }}
            onError={(event) => {
              const image = event.currentTarget;
              if (image.dataset.fallback === '1') {
                return;
              }
              image.dataset.fallback = '1';
              image.src = `data:image/svg+xml;charset=utf-8,${screenshotFallbackSvg}`;
              image.classList.add('is-fallback');
            }}
          />
        </a>
      </Tooltip>
    );
  }

  return (
    <Tooltip title={screenshotError || '暂无截图'}>
      <span
        className={`site-screenshot-thumb-placeholder${screenshotError ? ' is-error' : ''}`}
        style={boxStyle}
        aria-label={screenshotError ? '截图失败' : '未截图'}
      >
        {screenshotError ? '失败' : '—'}
      </span>
    </Tooltip>
  );
}
