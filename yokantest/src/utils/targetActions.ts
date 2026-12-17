export interface TargetActionInfo {
  original: string;
  copyLabel: string;
  copyValue: string;
  url: string;
  visitUrl: string;
  domain: string;
  ips: string[];
}

const IPV4_RE =
  /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;
const IPV4_GLOBAL_RE =
  /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;
const DOMAIN_RE =
  /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/;
const HOST_PORT_RE = /^(?:\[([^\]]+)\]|([^:/\s]+)):(\d{1,5})$/;

const trimTargetText = (value: unknown) =>
  String(value ?? '')
    .replace(/[\u200B-\u200D\uFEFF]/g, '')
    .trim();

const stripPort = (value: string) => {
  if (/^\[[^\]]+\]:\d+$/.test(value)) {
    return value.replace(/^\[([^\]]+)\]:\d+$/, '$1');
  }
  if (/^[^:/\s]+:\d+$/.test(value)) {
    return value.replace(/:\d+$/, '');
  }
  return value;
};

const normalizeHost = (value: string) =>
  stripPort(value.replace(/^\*\./, '').replace(/\.$/, '').toLowerCase());

const isValidPort = (value: string) => {
  const port = Number(value);
  return Number.isInteger(port) && port > 0 && port <= 65535;
};

const parseURL = (value: string) => {
  try {
    const parsed = new URL(value);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    return parsed;
  } catch {
    return null;
  }
};

const parseHostLikeAsURL = (value: string) => {
  if (!value || /\s/.test(value) || value.includes('@')) return null;
  if (!value.includes('.') && !HOST_PORT_RE.test(value)) return null;
  return parseURL(`http://${value}`);
};

export const getTargetActionInfo = (value: unknown): TargetActionInfo | null => {
  const original = trimTargetText(value);
  if (!original || original === '-') return null;

  const fullURL = parseURL(original);
  const hostLikeURL = fullURL ? null : parseHostLikeAsURL(original);
  const parsed = fullURL || hostLikeURL;
  const hostname = parsed?.hostname ? normalizeHost(parsed.hostname) : '';
  const hostPort = HOST_PORT_RE.exec(original);
  const explicitHost = hostPort && isValidPort(hostPort[3])
    ? normalizeHost(hostPort[1] || hostPort[2] || '')
    : '';
  const host = hostname || explicitHost;
  const domain = host && DOMAIN_RE.test(host) && !IPV4_RE.test(host) ? host : '';
  const ipSet = new Set<string>();

  if (host && IPV4_RE.test(host)) {
    ipSet.add(host);
  }
  for (const match of original.matchAll(IPV4_GLOBAL_RE)) {
    ipSet.add(match[0]);
  }

  const url = fullURL?.toString() || '';
  const visitUrl = url || (parsed?.hostname ? parsed.toString() : '');
  const ips = Array.from(ipSet);
  const copyLabel = url
    ? 'URL'
    : domain
      ? '域名'
      : ips.length > 0
        ? 'IP'
        : '文本';

  return {
    original,
    copyLabel,
    copyValue: original,
    url,
    visitUrl,
    domain,
    ips,
  };
};
