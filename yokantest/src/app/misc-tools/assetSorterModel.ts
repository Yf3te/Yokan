export type SortBucketKey =
  | 'urlAddresses'
  | 'mainDomains'
  | 'subdomains'
  | 'ipAddresses'
  | 'subdomainIpCompact'
  | 'cSegments';

export type SortDraft = Record<SortBucketKey, string>;

export const DEFAULT_DRAFT: SortDraft = {
  urlAddresses: '',
  mainDomains: '',
  subdomains: '',
  ipAddresses: '',
  subdomainIpCompact: '',
  cSegments: '',
};

const MULTI_LEVEL_SUFFIXES = new Set([
  'ac.cn',
  'com.cn',
  'edu.cn',
  'gov.cn',
  'mil.cn',
  'net.cn',
  'org.cn',
  'co.uk',
  'org.uk',
  'gov.uk',
  'ac.uk',
  'com.au',
  'net.au',
  'org.au',
  'co.jp',
  'com.hk',
  'com.tw',
  'org.tw',
]);

const IPV4_EXACT_REGEX = /^(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const CIDR_EXACT_REGEX = /^(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\/(?:[0-9]|[12][0-9]|3[0-2])$/;
const IPV4_GLOBAL_REGEX = /\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b/g;
const DOMAIN_GLOBAL_REGEX = /\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}\b/g;
const LABELED_LINE_REGEX = /^(.+?)\s*\[(.+?)\]\s*$/;

function normalizeLine(value: string): string {
  return value.replace(/\r\n?/g, '\n').trim();
}

export function normalizeMultilineText(value: string): string {
  const rows = splitLines(value);
  return rows.join('\n');
}

export function splitLines(value: string): string[] {
  return value
    .replace(/\r\n?/g, '\n')
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean);
}

export function countLines(value: string): number {
  return splitLines(value).length;
}

function isIPv4(value: string): boolean {
  return IPV4_EXACT_REGEX.test(value);
}

function isCIDR(value: string): boolean {
  return CIDR_EXACT_REGEX.test(value);
}

function parseURL(value: string): URL | null {
  try {
    return new URL(value);
  } catch {
    return null;
  }
}

function normalizeDomain(value: string): string {
  return value.toLowerCase().replace(/^\*\./, '').replace(/\.$/, '').trim();
}

function isDomain(value: string): boolean {
  const normalized = normalizeDomain(value);
  if (!normalized || normalized.length > 253 || !normalized.includes('.')) {
    return false;
  }
  if (isIPv4(normalized)) {
    return false;
  }
  return normalized
    .split('.')
    .every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label));
}

export function getRootDomain(value: string): string {
  const normalized = normalizeDomain(value);
  const parts = normalized.split('.').filter(Boolean);
  if (parts.length <= 2) {
    return normalized;
  }

  const tailTwo = parts.slice(-2).join('.');
  if (MULTI_LEVEL_SUFFIXES.has(tailTwo) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }

  return parts.slice(-2).join('.');
}

function isMainDomain(value: string): boolean {
  const normalized = normalizeDomain(value);
  return normalized === getRootDomain(normalized);
}

function extractIPv4s(value: string): string[] {
  const matches = value.match(IPV4_GLOBAL_REGEX) || [];
  return Array.from(new Set(matches.map((item) => item.trim())));
}

function extractDomains(value: string): string[] {
  const matches = value.match(DOMAIN_GLOBAL_REGEX) || [];
  return Array.from(
    new Set(
      matches
        .map((item) => normalizeDomain(item))
        .filter((item) => isDomain(item))
    )
  );
}

function buildCSegment(ip: string): string {
  const [a, b, c] = ip.split('.');
  return `${a}.${b}.${c}.0/24`;
}

function appendUnique(target: string[], value: string) {
  if (!value || target.includes(value)) {
    return;
  }
  target.push(value);
}

function appendDomain(target: string[], value: string) {
  const normalized = normalizeDomain(value);
  if (!normalized) {
    return;
  }
  appendUnique(target, normalized);
}

function appendDerivedDomainBuckets(mainDomains: string[], subdomains: string[], value: string) {
  const normalized = normalizeDomain(value);
  if (!normalized || !isDomain(normalized)) {
    return;
  }

  const rootDomain = getRootDomain(normalized);
  appendUnique(mainDomains, rootDomain);
  if (!isMainDomain(normalized)) {
    appendUnique(subdomains, normalized);
  }
}

function applyLabeledLine(
  line: string,
  buckets: Record<SortBucketKey, string[]>
): boolean {
  const matches = line.match(LABELED_LINE_REGEX);
  if (!matches) {
    return false;
  }

  const rawValue = matches[1].trim();
  const rawLabel = matches[2].trim();

  switch (rawLabel) {
    case 'URL': {
      appendUnique(buckets.urlAddresses, rawValue);
      const parsed = parseURL(rawValue);
      if (parsed) {
        if (isIPv4(parsed.hostname)) {
          appendUnique(buckets.ipAddresses, parsed.hostname);
          appendUnique(buckets.cSegments, buildCSegment(parsed.hostname));
        } else {
          appendDerivedDomainBuckets(buckets.mainDomains, buckets.subdomains, parsed.hostname);
        }
      }
      return true;
    }
    case '主域名':
    case '域名':
      appendDomain(buckets.mainDomains, rawValue);
      return true;
    case '子域名':
      appendDerivedDomainBuckets(buckets.mainDomains, buckets.subdomains, rawValue);
      appendDomain(buckets.subdomains, rawValue);
      return true;
    case 'IP地址':
      if (isIPv4(rawValue)) {
        appendUnique(buckets.ipAddresses, rawValue);
        appendUnique(buckets.cSegments, buildCSegment(rawValue));
      }
      return true;
    case 'C段地址':
      if (isCIDR(rawValue)) {
        appendUnique(buckets.cSegments, rawValue);
      }
      return true;
    default:
      return false;
  }
}

export function autoSortAssets(rawInput: string): SortDraft {
  const buckets: Record<SortBucketKey, string[]> = {
    urlAddresses: [],
    mainDomains: [],
    subdomains: [],
    ipAddresses: [],
    subdomainIpCompact: [],
    cSegments: [],
  };

  for (const line of splitLines(rawInput)) {
    if (applyLabeledLine(line, buckets)) {
      continue;
    }

    const parsedURL = parseURL(line);
    if (parsedURL) {
      appendUnique(buckets.urlAddresses, line);
      if (isIPv4(parsedURL.hostname)) {
        appendUnique(buckets.ipAddresses, parsedURL.hostname);
        appendUnique(buckets.cSegments, buildCSegment(parsedURL.hostname));
      } else if (isDomain(parsedURL.hostname)) {
        appendDerivedDomainBuckets(buckets.mainDomains, buckets.subdomains, parsedURL.hostname);
      }
      continue;
    }

    if (isCIDR(line)) {
      appendUnique(buckets.cSegments, line);
      continue;
    }

    if (isIPv4(line)) {
      appendUnique(buckets.ipAddresses, line);
      appendUnique(buckets.cSegments, buildCSegment(line));
      continue;
    }

    const ips = extractIPv4s(line);
    const domains = extractDomains(line);

    if (ips.length > 0) {
      for (const ip of ips) {
        appendUnique(buckets.ipAddresses, ip);
        appendUnique(buckets.cSegments, buildCSegment(ip));
      }
    }

    if (domains.length > 0) {
      for (const domain of domains) {
        appendDerivedDomainBuckets(buckets.mainDomains, buckets.subdomains, domain);
      }
    }

    if (ips.length > 0 && domains.length > 0) {
      for (const domain of domains) {
        for (const ip of ips) {
          appendUnique(buckets.subdomainIpCompact, `${normalizeDomain(domain)} ${ip}`);
        }
      }
      continue;
    }

    if (domains.length === 1 && line === domains[0]) {
      if (isMainDomain(domains[0])) {
        appendDomain(buckets.mainDomains, domains[0]);
      } else {
        appendDomain(buckets.subdomains, domains[0]);
      }
    }
  }

  return {
    urlAddresses: buckets.urlAddresses.join('\n'),
    mainDomains: buckets.mainDomains.join('\n'),
    subdomains: buckets.subdomains.join('\n'),
    ipAddresses: buckets.ipAddresses.join('\n'),
    subdomainIpCompact: buckets.subdomainIpCompact.join('\n'),
    cSegments: buckets.cSegments.join('\n'),
  };
}
