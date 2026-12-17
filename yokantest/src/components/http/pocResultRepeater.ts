export interface POCReplayMeta {
  parsedUrl?: string;
  statusCode?: number;
  durationMs?: number;
  truncated?: boolean;
  contentType?: string;
  contentSize?: number;
  error?: string;
}

export const DEFAULT_REPLAY_META: POCReplayMeta = {};
export const DEFAULT_REPLAY_TIMEOUT_MS = 15000;
export const DEFAULT_REPLAY_USER_AGENT =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36";
export const RAW_HTTP_REQUEST_PATTERN =
  /^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|TRACE|CONNECT)\s+/i;

export const isRawHttpRequest = (value?: string) =>
  Boolean(value && RAW_HTTP_REQUEST_PATTERN.test(value.trim()));

export function normalizeReplayTargetUrl(target?: string) {
  if (!target) return "";
  const trimmed = target.trim();
  if (!trimmed) return "";
  if (/^https?:\/\//i.test(trimmed)) return trimmed;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed)) return trimmed;
  if (/^[^/\s]+\.[^/\s]+/.test(trimmed) || /^[^/\s]+:\d+/.test(trimmed)) {
    return `https://${trimmed.replace(/^\/+/, "")}`;
  }
  return "";
}

export function parseCurlCommand(curlCommand: string) {
  const command = curlCommand.replace(/\\\r?\n/g, " ").trim();
  let method = "GET";
  const headers: Record<string, string> = {};
  let body = "";

  const methodMatch = command.match(/(?:^|\s)-X\s+["']?([A-Z]+)["']?/i);
  if (methodMatch?.[1]) method = methodMatch[1].toUpperCase();

  const urlMatch =
    command.match(/curl\s+(?:-[^\s]+\s+)*["'](https?:\/\/[^"']+)["']/i) ||
    command.match(/["'](https?:\/\/[^"']+)["']/i);
  const url = urlMatch?.[1] || "";

  for (const match of command.matchAll(
    /(?:^|\s)-H\s+["']([^:"']+):\s*([^"']*)["']/gi,
  )) {
    headers[match[1].trim()] = match[2].trim();
  }

  const bodyMatch =
    command.match(/(?:^|\s)--data-raw\s+["']([\s\S]*?)["'](?=\s+-|$)/i) ||
    command.match(/(?:^|\s)--data\s+["']([\s\S]*?)["'](?=\s+-|$)/i) ||
    command.match(/(?:^|\s)-d\s+["']([\s\S]*?)["'](?=\s+-|$)/i);
  if (bodyMatch?.[1]) body = bodyMatch[1];

  return { method, url, headers, body };
}

export function buildRawRequestFromCurl(
  curlCommand: string,
  fallbackUrl?: string,
) {
  const parsed = parseCurlCommand(curlCommand);
  const resolvedUrl = normalizeReplayTargetUrl(parsed.url || fallbackUrl);
  if (!resolvedUrl) return "";

  const targetUrl = new URL(resolvedUrl);
  const path = `${targetUrl.pathname || "/"}${targetUrl.search || ""}`;
  const host = parsed.headers.Host || parsed.headers.host || targetUrl.host;
  const headerEntries = Object.entries(parsed.headers).filter(
    ([key]) =>
      key.toLowerCase() !== "host" && key.toLowerCase() !== "content-length",
  );

  let raw = `${parsed.method} ${path} HTTP/1.1\r\nHost: ${host}\r\n`;
  if (!headerEntries.some(([key]) => key.toLowerCase() === "user-agent")) {
    raw += `User-Agent: ${DEFAULT_REPLAY_USER_AGENT}\r\n`;
  }
  if (!headerEntries.some(([key]) => key.toLowerCase() === "accept")) {
    raw += "Accept: */*\r\n";
  }
  if (!headerEntries.some(([key]) => key.toLowerCase() === "connection")) {
    raw += "Connection: close\r\n";
  }

  for (const [key, value] of headerEntries) {
    raw += `${key}: ${value}\r\n`;
  }

  if (parsed.body) {
    raw += `Content-Length: ${
      new TextEncoder().encode(parsed.body).length
    }\r\n\r\n${parsed.body}`;
  } else {
    raw += "\r\n";
  }

  return raw;
}

export function buildFallbackRawRequest(target?: string) {
  const normalized = normalizeReplayTargetUrl(target);
  if (!normalized) return "";

  const url = new URL(normalized);
  return [
    `GET ${(url.pathname || "/") + (url.search || "")} HTTP/1.1`,
    `Host: ${url.host}`,
    `User-Agent: ${DEFAULT_REPLAY_USER_AGENT}`,
    "Accept: */*",
    "Connection: close",
    "",
    "",
  ].join("\r\n");
}

export function getReplayDraft(result: any) {
  const targetUrl =
    normalizeReplayTargetUrl(
      result?.metadata?.matched_url ||
        result?.metadata?.url ||
        result?.target ||
        result?.matched_at ||
        result?.host ||
        result?.url,
    ) || "";
  const rawRequest =
    result?.request || result?.metadata?.http_request || result?.http_request || "";
  if (isRawHttpRequest(rawRequest)) {
    return {
      requestRaw: rawRequest,
      defaultUrl: targetUrl,
      sourceHint: "已加载扫描结果中的原始 HTTP 请求，可直接修改后重发。",
    };
  }

  const curlCommand =
    result?.curl_command ||
    result?.metadata?.curl_command ||
    result?.["curl-command"] ||
    "";
  if (curlCommand) {
    const fromCurl = buildRawRequestFromCurl(curlCommand, targetUrl);
    if (fromCurl) {
      return {
        requestRaw: fromCurl,
        defaultUrl: targetUrl,
        sourceHint: "当前结果只记录了 cURL，已自动转换成可编辑的 raw HTTP 请求。",
      };
    }
  }

  const fallbackRequest = buildFallbackRawRequest(targetUrl);
  return {
    requestRaw: fallbackRequest,
    defaultUrl: targetUrl,
    sourceHint: fallbackRequest
      ? "当前结果未保留完整请求，已按命中目标生成基础请求，可手动补充后调试。"
      : "当前结果未包含可重放请求，请手动粘贴 raw HTTP 请求进行调试。",
  };
}
