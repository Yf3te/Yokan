import { getApiBaseUrl } from '@/utils/apiConfig';

export const SITE_SCREENSHOT_THUMB_SIZE = 32;

const getBackendOrigin = () =>
  getApiBaseUrl()
    .trim()
    .replace(/\/+$/, '')
    .replace(/\/api(?:\/v\d+)?$/i, '');

const parseScreenshotObject = (value: unknown): Record<string, any> | null => {
  if (!value) return null;
  if (typeof value === 'object') return value as Record<string, any>;
  if (typeof value !== 'string') return null;

  const trimmed = value.trim();
  if (!trimmed || trimmed[0] !== '{') return null;

  try {
    const parsed = JSON.parse(trimmed);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? parsed as Record<string, any>
      : null;
  } catch {
    return null;
  }
};

const firstString = (...values: unknown[]): string => {
  for (const value of values) {
    if (typeof value !== 'string') continue;
    const trimmed = value.trim();
    if (trimmed) return trimmed;
  }
  return '';
};

const publicUploadsPath = (raw: string): string => {
  const normalized = raw.replace(/\\/g, '/');
  const uploadsIndex = normalized.indexOf('/uploads/');
  if (uploadsIndex >= 0) {
    return normalized.slice(uploadsIndex);
  }
  const relativeUploadsIndex = normalized.indexOf('uploads/');
  if (relativeUploadsIndex >= 0) {
    return `/${normalized.slice(relativeUploadsIndex)}`;
  }
  const screenshotDirIndex = normalized.indexOf('site-screenshots/');
  if (screenshotDirIndex >= 0) {
    return `/uploads/${normalized.slice(screenshotDirIndex)}`;
  }
  return raw;
};

export const getRawSiteScreenshotUrl = (record: any): string => {
  const screenshot = record?.screenshot ?? record?.Screenshot;
  const screenshotObject =
    parseScreenshotObject(screenshot) ||
    parseScreenshotObject(record?.site_screenshot) ||
    parseScreenshotObject(record?.screenshot_meta);

  const explicitUrl = firstString(
    record?.screenshot_url,
    record?.screenshotUrl,
    record?.screenshotURL,
    record?.ScreenshotURL,
    record?.screenshot_public_url,
    record?.screenshotPublicUrl,
    record?.site_screenshot_url,
    screenshotObject?.url,
    screenshotObject?.URL,
    screenshotObject?.screenshot_url,
    screenshotObject?.screenshotUrl,
    screenshotObject?.public_url,
    screenshotObject?.publicUrl,
    screenshotObject?.src,
    screenshotObject?.image,
    record?.screenshot_path,
    record?.screenshotPath,
    record?.ScreenshotPath,
    record?.site_screenshot_path,
    screenshotObject?.path,
    screenshotObject?.Path,
    screenshotObject?.public_path,
    screenshotObject?.publicPath,
    screenshotObject?.file,
  );
  if (explicitUrl) return explicitUrl;

  if (screenshotObject) return '';

  return typeof screenshot === 'string' ? screenshot.trim() : '';
};

export const resolveSiteScreenshotUrl = (record: any): string => {
  const raw = getRawSiteScreenshotUrl(record).trim();
  if (!raw) return '';
  if (/^(https?:)?\/\//i.test(raw) || raw.startsWith('data:') || raw.startsWith('blob:')) {
    return raw;
  }

  const publicPath = publicUploadsPath(raw);
  const origin = getBackendOrigin();
  return publicPath.startsWith('/') ? `${origin}${publicPath}` : `${origin}/${publicPath}`;
};

export const getSiteScreenshotError = (record: any): string => {
  const screenshotObject =
    parseScreenshotObject(record?.screenshot ?? record?.Screenshot) ||
    parseScreenshotObject(record?.site_screenshot) ||
    parseScreenshotObject(record?.screenshot_meta);
  return firstString(
    record?.screenshot_error,
    record?.screenshotError,
    record?.ScreenshotError,
    screenshotObject?.error,
    screenshotObject?.Error,
  );
};
