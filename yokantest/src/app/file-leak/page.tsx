"use client";

import { useState, useEffect, useRef, useCallback, useMemo } from "react";
import { createPortal } from "react-dom";
import { useLanguage } from "@/contexts/LanguageContext";
import { usePersistentStateEx, useToolState } from "@/hooks/usePersistentState";
import { authFetch } from "@/app/api/apiService";
import { getApiBaseUrl } from "@/utils/apiConfig";
import { useTaskManager, TaskStatus } from "@/contexts/TaskManagerContext";
import { MiscConfigButton, MiscResultsWorkspace } from "@/components/layout/MiscResultsWorkspace";
import { useBufferedResultPersistence } from "@/hooks/useBufferedResultPersistence";
import { persistentGet, persistentSet } from "@/utils/persistentCache";

const DEFAULT_EXCLUDE_EXTENSIONS = ['.jpg', '.jpeg', '.png', '.css', '.js'];
const DEFAULT_SCAN_MODES = ["wayback", "crawler", "smart_dict", "backup", "headless"];
const FILE_LEAK_INCREMENTAL_LIMIT = 800;
const FILE_LEAK_HISTORY_PAGE_LIMIT = 1000;
const FILE_LEAK_RUNTIME_EVENT_LIMIT = 160;
const FILE_LEAK_RUNTIME_RENDER_LIMIT = 10;

const parseExtensionInput = (value: string): string[] => {
  return value
    .split(/[,，\s]+/)
    .map((item) => {
      const trimmed = item.trim().toLowerCase();
      if (!trimmed) return '';
      return trimmed.startsWith('.') ? trimmed : `.${trimmed}`;
    })
    .filter(Boolean);
};

const formatExtensionInput = (list: string[]) => list.join(',');

const parseStatusCodesInput = (value: string): number[] => {
  return value
    .split(/[,，\s]+/)
    .map((item) => {
      const trimmed = item.trim();
      if (!trimmed) return null;
      const code = parseInt(trimmed, 10);
      return isNaN(code) ? null : code;
    })
    .filter((code): code is number => code !== null && code > 0 && code < 1000);
};

interface FileLeakConfig {
  scan_modes: string[];
  max_depth: number;
  concurrency: number;
  request_timeout: number;
  custom_dict: string[];
  exclude_extensions: string[];
  exclude_status_codes: number[];
  enable_ai_filter: boolean;
  custom_headers: string;  // 🔥 自定义请求头
  base_api_path: string;   // 🔥 Base API 路径（拼接在基础 URL 后面）
}

interface FileLeakResult {
  id: number;
  file_path: string;
  full_url: string;
  source: string;
  status_code: number;
  content_size: number;
  ai_comment?: string;
  path_category?: string;
  inferred_params?: string;
  ai_risk_level?: string;
}

interface ReplayResponseData {
  parsed_url: string;
  request_raw: string;
  response_raw: string;
  status_code: number;
  duration_ms: number;
  truncated: boolean;
  content_type?: string;
  content_size?: number;
  saved_result?: FileLeakResult;
}

interface ReplayFuzzItem {
  payload: string;
  parsed_url?: string;
  status_code?: number;
  duration_ms?: number;
  truncated?: boolean;
  request_raw?: string;
  response_raw?: string;
  error?: string;
}

interface FuzzSession {
  id: string;
  createdAt: number;
  template: string;
  payloadCount: number;
  results: ReplayFuzzItem[];
}

interface DiscoveredRoute {
  path: string;
  source: string;
  source_url?: string;
  evidence_type?: string;
  context?: string;
}

interface RuntimeEvent {
  type?: string;
  level?: string;
  stage?: string;
  message: string;
  target?: string;
  data?: Record<string, unknown>;
  timestamp?: number;
}

const normalizeRuntimeEvent = (raw: unknown): RuntimeEvent | null => {
  let event = raw;
  if (typeof event === "string") {
    const rawText = event;
    try {
      event = JSON.parse(rawText);
    } catch {
      const message = rawText.trim();
      return message ? { message, timestamp: Date.now() } : null;
    }
  }
  if (!event || typeof event !== "object") {
    return null;
  }

  const value = event as Record<string, unknown>;
  const message = String(value.message || value.stage || value.type || "").trim();
  if (!message) {
    return null;
  }
  const data = value.data && typeof value.data === "object" ? value.data as Record<string, unknown> : undefined;
  const target = typeof value.target === "string"
    ? value.target
    : (data && typeof data.target === "string" ? data.target : undefined);
  return {
    type: typeof value.type === "string" ? value.type : undefined,
    level: typeof value.level === "string" ? value.level : undefined,
    stage: typeof value.stage === "string" ? value.stage : undefined,
    message,
    target,
    data,
    timestamp: typeof value.timestamp === "number" ? value.timestamp : Date.now(),
  };
};

const formatRuntimeTimestamp = (timestamp?: number) => {
  if (!timestamp) return "--:--:--";
  return new Date(timestamp).toLocaleTimeString("zh-CN", {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
};

// 🔥 敏感信息发现结果
interface SensitiveInfoItem {
  id: number;
  task_id: number;
  source_url: string;
  file_name: string;
  info_type: string;
  info_value: string;
  context: string;
  category: string;
  risk_level: string;
}

// 持久化状态类型（只保存配置，不保存结果）
interface FileLeakState {
  urls: string;
  config: FileLeakConfig;
  customDictInput: string;
  extensionFilterInput: string;
  statusCodeFilterInput: string;
  dictCategory: string;
}

  // 🔢 Fuzz 默认并发与 payload 上限
  const MAX_FUZZ_PAYLOADS = 20000;

const defaultFileLeakState: FileLeakState = {
  urls: '',
  config: {
    scan_modes: DEFAULT_SCAN_MODES,
    max_depth: 5,
    concurrency: 200,
    request_timeout: 3,
    custom_dict: [],
    exclude_extensions: DEFAULT_EXCLUDE_EXTENSIONS,
    exclude_status_codes: [404, 403, 500, 503, 412, 418],  // 🔥 添加 412/418 WAF 状态码
    enable_ai_filter: false,  // 🔥 默认关闭AI过滤，用户自己的规则过滤足够了
    custom_headers: '',  // 🔥 默认空，使用内置请求头
    base_api_path: '',   // 🔥 默认空，不拼接 Base API 路径
  },
  customDictInput: '',
  extensionFilterInput: formatExtensionInput(DEFAULT_EXCLUDE_EXTENSIONS),
  statusCodeFilterInput: '404,403,500,503,412,418,400,410,419',  // 🔥 添加 412/418 WAF 状态码
  dictCategory: 'custom',
};

const getFileLeakResultKey = (item: FileLeakResult) => (
  item.id ? `id:${item.id}` : `url:${item.full_url}`
);

const mergeFileLeakResults = (current: FileLeakResult[], incoming: FileLeakResult[]) => {
  if (!incoming.length) return { next: current, added: [] as FileLeakResult[] };

  const existingKeys = new Set(current.map(getFileLeakResultKey));
  const existingUrls = new Set(current.map((item) => item.full_url).filter(Boolean));
  const added = incoming.filter((item) => {
    const key = getFileLeakResultKey(item);
    if (existingKeys.has(key)) return false;
    if (!item.id && item.full_url && existingUrls.has(item.full_url)) return false;
    existingKeys.add(key);
    if (item.full_url) existingUrls.add(item.full_url);
    return true;
  });

  if (added.length === 0) return { next: current, added };
  return { next: [...added.slice().reverse(), ...current], added };
};

export default function FileLeakPage() {
  const { language } = useLanguage();
  const isZh = language.startsWith("zh");
  const { addTask, updateTask } = useTaskManager();
  const taskManagerIdRef = useRef<string | null>(null);
  
  // 🔥 使用持久化状态
  const { state, updateField } = useToolState<FileLeakState>(
    'file-leak',
    defaultFileLeakState,
    { driver: 'indexeddb', debounceMs: 800, compress: true }
  );
  
  // 非持久化状态（运行时状态）
  const [loading, setLoading] = useState(false);
  const [results, setResults] = useState<FileLeakResult[]>([]);
  const resultsRef = useRef<FileLeakResult[]>([]);
  const restoredResultsRef = useRef(false);
  const [sourceFilter, setSourceFilter] = useState<string>("all");
  const [currentPage, setCurrentPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);
  
  // 实时更新相关状态
  const [taskId, setTaskId, , taskIdMeta] = usePersistentStateEx<number | null>(
    'yokan:file-leak:lastTaskId',
    null,
    { driver: 'indexeddb', debounceMs: 0 }
  );
  const [taskStatus, setTaskStatus, , taskStatusMeta] = usePersistentStateEx<string>(
    'yokan:file-leak:taskStatus',
    '',
    { driver: 'indexeddb', debounceMs: 0 }
  );
  const resultPersistence = useBufferedResultPersistence<FileLeakResult>({
    storageKey: 'misc-tool-results:file-leak',
    taskId,
    chunkFlushCount: 100,
    chunkFlushMs: 5000,
  });
  const lastSinceRef = useRef<number>(0);
  const lastResultIdRef = useRef<number>(0);
  const incrementalFetchInFlightRef = useRef(false);
  const runtimeFetchInFlightRef = useRef(false);
  const runtimeEventOffsetRef = useRef(0);
  const pollingIntervalRef = useRef<NodeJS.Timeout | null>(null);
  const activeTaskIdRef = useRef<number | null>(null);
  const [runtimeEvents, setRuntimeEvents] = useState<RuntimeEvent[]>([]);
  
  // 🔥 自定义请求头弹窗状态
  const [headersModalVisible, setHeadersModalVisible] = useState(false);
  
  // 🔥 历史任务相关状态
  const [historyModalVisible, setHistoryModalVisible] = useState(false);
  const [historyTasks, setHistoryTasks] = usePersistentStateEx<any[]>(
    'yokan:file-leak:historyTasks',
    [],
    { driver: 'indexeddb', debounceMs: 1000, compress: true }
  );
  const [selectedTaskIds, setSelectedTaskIds] = useState<number[]>([]);
  const [loadingHistory, setLoadingHistory] = useState(false);
  const [includeHiddenTasks, setIncludeHiddenTasks] = usePersistentStateEx(
    'yokan:file-leak:includeHiddenTasks',
    false,
    { driver: 'localStorage', debounceMs: 0 }
  );
  
  // 🔥 排序状态：'size_desc' | 'size_asc' | 'source'
  const [sortBy, setSortBy] = useState<'size_desc' | 'size_asc' | 'source'>('source');
  
  // 🔥 站点路由/端点弹窗状态
  const [routesModalVisible, setRoutesModalVisible] = useState(false);
  const [discoveredRoutes, setDiscoveredRoutes] = usePersistentStateEx<DiscoveredRoute[]>(
    'yokan:file-leak:discoveredRoutes',
    [],
    { driver: 'indexeddb', debounceMs: 1000, compress: true }
  );
  const [loadingRoutes, setLoadingRoutes] = useState(false);
  const [routesFilter, setRoutesFilter] = useState<string>("");
  
  // 🔥 AI Fuzz 状态
  const [aiFuzzLoading, setAiFuzzLoading] = useState(false);
  const [aiFuzzResults, setAiFuzzResults] = usePersistentStateEx<{base_path: string; generated_paths: string[]; reason: string}[]>(
    'yokan:file-leak:aiFuzzResults',
    [],
    { driver: 'indexeddb', debounceMs: 1200, compress: true }
  );
  const [aiFuzzModalVisible, setAiFuzzModalVisible] = useState(false);
  const [selectedFuzzPaths, setSelectedFuzzPaths] = usePersistentStateEx<string[]>(
    'yokan:file-leak:selectedFuzzPaths',
    [],
    { driver: 'indexeddb', debounceMs: 500, compress: true }
  );
  
  // 🔥 Base API 路径配置弹窗状态
  const [baseApiPathModalVisible, setBaseApiPathModalVisible] = useState(false);

  // 🔥 敏感信息相关状态
  const [sensitiveInfoVisible, setSensitiveInfoVisible] = useState(false);
  const [sensitiveInfoResults, setSensitiveInfoResults] = useState<SensitiveInfoItem[]>([]);
  const [sensitiveInfoLoading, setSensitiveInfoLoading] = useState(false);
  const [sensitiveInfoCategory, setSensitiveInfoCategory] = useState<string>("all");
  const [sensitiveRiskStats, setSensitiveRiskStats] = useState<Record<string, number>>({});

  // 🔥 重发包调试弹窗
  const [replayModalVisible, setReplayModalVisible] = useState(false);
  const [replayTab, setReplayTab] = useState<"single" | "fuzz">("single");
  const [replayLoading, setReplayLoading] = useState(false);
  const [replaySaving, setReplaySaving] = useState(false);
  const [replayReqRaw, setReplayReqRaw] = useState<string>("");
  const [replayRespRaw, setReplayRespRaw] = useState<string>("");
  const [replayMeta, setReplayMeta] = useState<{status?: number; duration?: number; truncated?: boolean; parsedUrl?: string; error?: string}>({});
  const [replayDefaultUrl, setReplayDefaultUrl] = useState<string>("");

  // 🔥 Fuzz（Intruder-like）
  const [fuzzTemplateRaw, setFuzzTemplateRaw] = useState<string>("");
  const [fuzzPayloadsInput, setFuzzPayloadsInput] = useState<string>("");
  const [fuzzConcurrency, setFuzzConcurrency] = useState<number>(5);
  const [fuzzRunning, setFuzzRunning] = useState(false);
  const [fuzzProgress, setFuzzProgress] = useState({ current: 0, total: 0 });
  const [fuzzResults, setFuzzResults] = usePersistentStateEx<ReplayFuzzItem[]>(
    'yokan:file-leak:fuzzResults',
    [],
    { driver: 'indexeddb', debounceMs: 1200, compress: true }
  );
  const [fuzzSelectedIndex, setFuzzSelectedIndex] = useState<number>(-1);
  const [fuzzSessions, setFuzzSessions] = usePersistentStateEx<FuzzSession[]>(
    'yokan:file-leak:fuzzSessions',
    [],
    { driver: 'indexeddb', debounceMs: 800, compress: true }
  );
  const [showFuzzHistory, setShowFuzzHistory] = useState(false);
  
  // 🔥 用于标记payload的textarea ref
  const replayReqTextareaRef = useRef<HTMLTextAreaElement>(null);

  const parseRawRequest = (raw: string) => {
    const normalized = raw.replaceAll("\r\n", "\n");
    const sections = normalized.split("\n\n");
    const head = sections[0] || "";
    const body = sections.length > 1 ? sections.slice(1).join("\n\n") : "";
    const lines = head.split("\n");
    const requestLine = (lines[0] || "").trim();
    const [method = "GET", path = "/", proto = "HTTP/1.1"] = requestLine.split(/\s+/);
    const headers: Array<{ k: string; v: string }> = [];
    for (const l of lines.slice(1)) {
      const line = l.trim();
      if (!line) continue;
      const idx = line.indexOf(":");
      if (idx <= 0) continue;
      const k = line.slice(0, idx).trim();
      const v = line.slice(idx + 1).trim();
      headers.push({ k, v });
    }
    return { method: method.toUpperCase(), path, proto, headers, body };
  };

  const upsertHeaderInRaw = (raw: string, headerKey: string, headerValue: string) => {
    const { method, path, proto, headers, body } = parseRawRequest(raw);
    const outHeaders: Array<{ k: string; v: string }> = [];
    let found = false;
    for (const h of headers) {
      if (h.k.toLowerCase() === headerKey.toLowerCase()) {
        if (!found) {
          outHeaders.push({ k: headerKey, v: headerValue });
          found = true;
        }
        continue;
      }
      outHeaders.push(h);
    }
    if (!found) outHeaders.push({ k: headerKey, v: headerValue });
    const head = [`${method} ${path} ${proto}`, ...outHeaders.map(h => `${h.k}: ${h.v}`)].join("\n");
    return body ? `${head}\n\n${body}` : `${head}\n\n`;
  };

  const removeHeaderInRaw = (raw: string, headerKey: string) => {
    const { method, path, proto, headers, body } = parseRawRequest(raw);
    const outHeaders = headers.filter(h => h.k.toLowerCase() !== headerKey.toLowerCase());
    const head = [`${method} ${path} ${proto}`, ...outHeaders.map(h => `${h.k}: ${h.v}`)].join("\n");
    return body ? `${head}\n\n${body}` : `${head}\n\n`;
  };

  const setMethodInRaw = (raw: string, nextMethod: string) => {
    const { path, proto, headers, body } = parseRawRequest(raw);
    const head = [`${nextMethod.toUpperCase()} ${path} ${proto}`, ...headers.map(h => `${h.k}: ${h.v}`)].join("\n");
    return body ? `${head}\n\n${body}` : `${head}\n\n`;
  };

  const setBodyInRaw = (raw: string, nextBody: string) => {
    const { method, path, proto, headers } = parseRawRequest(raw);
    const head = [`${method} ${path} ${proto}`, ...headers.map(h => `${h.k}: ${h.v}`)].join("\n");
    return `${head}\n\n${nextBody || ""}`;
  };

  const getHeaderValue = (headers: Array<{ k: string; v: string }>, key: string) => {
    const h = headers.find(x => x.k.toLowerCase() === key.toLowerCase());
    return h?.v || "";
  };

  const parseUrlEncoded = (body: string) => {
    const params = new URLSearchParams(body);
    const obj: Record<string, string> = {};
    params.forEach((v, k) => { obj[k] = v; });
    return obj;
  };

  const toUrlEncoded = (obj: Record<string, any>) => {
    const params = new URLSearchParams();
    Object.entries(obj).forEach(([k, v]) => params.set(k, String(v ?? "")));
    return params.toString();
  };

  const toMultipart = (obj: Record<string, any>) => {
    const boundary = `----yokanBoundary${Date.now()}`;
    const chunks: string[] = [];
    Object.entries(obj).forEach(([k, v]) => {
      chunks.push(`--${boundary}\r\nContent-Disposition: form-data; name="${k}"\r\n\r\n${String(v ?? "")}\r\n`);
    });
    chunks.push(`--${boundary}--\r\n`);
    return { body: chunks.join(""), contentType: `multipart/form-data; boundary=${boundary}` };
  };

  const detectBodyType = (raw: string): "urlencoded" | "json" | "multipart" => {
    const parsed = parseRawRequest(raw);
    const ct = getHeaderValue(parsed.headers, "Content-Type").toLowerCase();
    if (ct.includes("application/json")) return "json";
    if (ct.includes("multipart/form-data")) return "multipart";
    return "urlencoded";
  };

  const parseMultipartSimple = (body: string) => {
    const obj: Record<string, any> = {};
    const nameRe = /Content-Disposition:\s*form-data;\s*name="([^"]+)"[\s\S]*?\r?\n\r?\n([\s\S]*?)\r?\n--/g;
    let m: RegExpExecArray | null;
    while ((m = nameRe.exec(body)) !== null) {
      const k = m[1];
      const v = (m[2] || "").replace(/\r?\n$/, "");
      obj[k] = v;
    }
    return obj;
  };

  const cleanRoutePath = (path: string): string => {
    let p = path.replace(/^"+|"+$/g, '').trim();
    if (p && !p.startsWith('/') && !/^https?:\/\//i.test(p) && !p.startsWith('//')) p = '/' + p;
    return p;
  };

  const extractQueryFromPath = (pathWithQuery: string) => {
    const idx = pathWithQuery.indexOf("?");
    if (idx < 0) return { path: pathWithQuery, query: "" };
    return { path: pathWithQuery.slice(0, idx) || "/", query: pathWithQuery.slice(idx + 1) };
  };

  const mergeQueryStrings = (a: string, b: string) => {
    const p = new URLSearchParams(a || "");
    const q = new URLSearchParams(b || "");
    q.forEach((v, k) => {
      // 如果同名参数已存在，追加一个同名值（更贴近真实场景）
      if (p.has(k)) p.append(k, v);
      else p.set(k, v);
    });
    return p.toString();
  };

  const hasBodyParams = (raw: string) => {
    const parsed = parseRawRequest(raw);
    const body = (parsed.body || "").trim();
    if (!body) return false;
    // json
    if (body.startsWith("{") || body.startsWith("[")) return true;
    // urlencoded
    if (body.includes("=")) return true;
    // multipart
    if (body.includes("Content-Disposition: form-data")) return true;
    return false;
  };

  const convertBodyTo = (target: "json" | "urlform" | "multipart") => {
    const current = detectBodyType(replayReqRaw);
    const parsed = parseRawRequest(replayReqRaw);
    const body = (parsed.body || "").trim();
    if (!body) return;

    let obj: Record<string, any> = {};
    try {
      if (current === "json") obj = body ? JSON.parse(body) : {};
      else if (current === "urlencoded") obj = body ? parseUrlEncoded(body) : {};
      else obj = body ? parseMultipartSimple(body) : {};
    } catch {
      setReplayMeta({ error: isZh ? "当前 body 无法解析，无法转换" : "Body parse failed; cannot convert" });
      return;
    }

    if (target === "json") {
      setReplayReqRaw(prev => setBodyInRaw(upsertHeaderInRaw(prev, "Content-Type", "application/json"), JSON.stringify(obj, null, 2)));
      return;
    }
    if (target === "urlform") {
      setReplayReqRaw(prev => setBodyInRaw(upsertHeaderInRaw(prev, "Content-Type", "application/x-www-form-urlencoded"), toUrlEncoded(obj)));
      return;
    }
    const mp = toMultipart(obj);
    setReplayReqRaw(prev => setBodyInRaw(upsertHeaderInRaw(prev, "Content-Type", mp.contentType), mp.body));
  };

  const cycleMethodSmart = () => {
    const parsed = parseRawRequest(replayReqRaw);
    const method = parsed.method;
    // 只在 GET -> POST 时做"query -> body"的自动搬运（符合你说的那条）
    if (method === "GET") {
      const { path, query } = extractQueryFromPath(parsed.path);
      if (query) {
        // 切到 POST 并把 query 放到 body（urlform）
        let next = replayReqRaw;
        next = setMethodInRaw(next, "POST");
        // 替换 path（去掉 query）
        const headLines = next.replaceAll("\r\n", "\n").split("\n\n")[0].split("\n");
        const rl = headLines[0] || "";
        const parts = rl.trim().split(/\s+/);
        if (parts.length >= 3) {
          headLines[0] = `POST ${path || "/"} ${parts[2]}`;
        }
        const newHead = headLines.join("\n");
        next = `${newHead}\n\n${query}`;
        next = upsertHeaderInRaw(next, "Content-Type", "application/x-www-form-urlencoded");
        setReplayReqRaw(next);
        return;
      }
      // GET 没 query：就普通切到 POST
      setReplayReqRaw(prev => setMethodInRaw(prev, "POST"));
      return;
    }

    // 🔥 反向：POST/PUT/PATCH -> GET（如果 body 是可解析参数，则自动搬到 URL query）
    if (method === "POST" || method === "PUT" || method === "PATCH") {
      const body = (parsed.body || "").trim();
      if (body) {
        const currentType = detectBodyType(replayReqRaw);
        let obj: Record<string, any> | null = null;
        try {
          if (currentType === "json") obj = JSON.parse(body);
          else if (currentType === "urlencoded") obj = parseUrlEncoded(body);
          else obj = null; // multipart 不自动搬（复杂）
        } catch {
          obj = null;
        }
        if (obj && typeof obj === "object") {
          const { path, query } = extractQueryFromPath(parsed.path);
          const fromBody = toUrlEncoded(obj);
          const merged = mergeQueryStrings(query, fromBody);
          let next = replayReqRaw;
          next = setMethodInRaw(next, "GET");
          // 替换请求行 path（带上 query）
          const headLines = next.replaceAll("\r\n", "\n").split("\n\n")[0].split("\n");
          const rl = headLines[0] || "";
          const parts = rl.trim().split(/\s+/);
          const proto = parts.length >= 3 ? parts[2] : "HTTP/1.1";
          headLines[0] = `GET ${merged ? `${path}?${merged}` : (path || "/")} ${proto}`;
          const newHead = headLines.join("\n");
          next = `${newHead}\n\n`; // 清空 body
          // GET 不应携带 body 相关头（保持干净）
          next = removeHeaderInRaw(next, "Content-Type");
          next = removeHeaderInRaw(next, "Content-Length");
          setReplayReqRaw(next);
          return;
        }
      }
      // body 不可搬运：直接切 GET（不改 path/body）
      setReplayReqRaw(prev => setMethodInRaw(prev, "GET"));
      return;
    }

    // 非 GET：循环切换，不做额外搬运，避免副作用
    const list = ["POST", "PUT", "PATCH", "DELETE", "GET"];
    const idx = Math.max(0, list.indexOf(method));
    const next = list[(idx + 1) % list.length];
    setReplayReqRaw(prev => setMethodInRaw(prev, next));
  };

  const buildDefaultRawRequest = (fullUrl: string) => {
    try {
      const u = new URL(fullUrl);
      const path = `${u.pathname}${u.search || ""}`;

      // 合并自定义请求头（每行 Header: value）
      const customHeaderLines = (state.config.custom_headers || "")
        .split("\n")
        .map(l => l.trim())
        .filter(l => l && !l.startsWith("#"));

      const baseHeaders = [
        `Host: ${u.host}`,
        `User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36`,
        `Accept: */*`,
        `Connection: close`,
        ...customHeaderLines,
      ];

      return `GET ${path || "/"} HTTP/1.1\n${baseHeaders.join("\n")}\n\n`;
    } catch {
      return `GET / HTTP/1.1\nHost: example.com\n\n`;
    }
  };

  const openReplayModal = (fullUrl: string) => {
    setReplayDefaultUrl(fullUrl);
    const base = buildDefaultRawRequest(fullUrl);
    setReplayReqRaw(base);
    // Fuzz 模板默认等于当前请求（由用户手动在 raw 中标记 §payload§ 注入点）
    setFuzzTemplateRaw(base);
    setReplayRespRaw("");
    setReplayMeta({});
    setReplayTab("single");
    setFuzzPayloadsInput("");
    setFuzzResults([]);
    setFuzzSelectedIndex(-1);
    setReplayModalVisible(true);
  };

  const sendReplay = async (save: boolean) => {
    if (!replayReqRaw.trim()) {
      alert(isZh ? "请求包不能为空" : "Request raw is empty");
      return;
    }
    if (save && !taskId) {
      alert(isZh ? "请先有一个任务ID（执行扫描或从历史任务加载结果）" : "Task ID is required to save");
      return;
    }

    try {
      save ? setReplaySaving(true) : setReplayLoading(true);
      setReplayMeta(prev => ({...prev, error: undefined}));

      const resp = await authFetch(`${getApiBaseUrl()}/file-leak/replay`, {
        method: "POST",
        body: JSON.stringify({
          task_id: taskId || 0,
          request_raw: replayReqRaw,
          default_url: replayDefaultUrl,
          timeout_ms: 15000,
          save,
        }),
      });
      const data = await resp.json();

      if (data.code !== 200 || !data.data) {
        setReplayMeta({ error: data.message || "请求失败" });
        return;
      }

      const d: ReplayResponseData = data.data;
      setReplayRespRaw(d.response_raw || "");
      setReplayReqRaw(d.request_raw || replayReqRaw);
      setReplayMeta({
        status: d.status_code,
        duration: d.duration_ms,
        truncated: d.truncated,
        parsedUrl: d.parsed_url,
      });

      // 🔥 手动保存：把 saved_result 插入当前结果列表
      if (save && d.saved_result) {
        const { next, added } = mergeFileLeakResults(resultsRef.current, [d.saved_result]);
        if (added.length > 0) {
          resultPersistence.appendChunk(added, taskId);
          resultsRef.current = next;
          setResults(next);
        }
      }
    } catch (e: any) {
      setReplayMeta({ error: e?.message || "请求异常" });
    } finally {
      save ? setReplaySaving(false) : setReplayLoading(false);
    }
  };

  const runFuzz = async () => {
    const templateRaw = replayReqRaw;
    const payloads = fuzzPayloadsInput
      .split("\n")
      .map(l => l.trim())
      .filter(Boolean);
    if (!templateRaw.trim()) {
      alert(isZh ? "模板请求(raw)不能为空" : "Template raw is empty");
      return;
    }
    if (!/§[^§]+§/.test(templateRaw)) {
      alert(isZh ? "请在模板请求中用 §任意名称§ 标记注入点，例如 §payload§ 或 §id§" : "Please add §marker§ in template raw (e.g. §payload§ or §id§)");
      return;
    }
    if (payloads.length === 0) {
      alert(isZh ? "请输入至少一个 payload（每行一个）" : "Please input at least one payload");
      return;
    }
    if (payloads.length > MAX_FUZZ_PAYLOADS) {
      alert(
        isZh
          ? `payload 太多（最多${MAX_FUZZ_PAYLOADS}条）`
          : `Too many payloads (max ${MAX_FUZZ_PAYLOADS})`
      );
      return;
    }

    try {
      setFuzzRunning(true);
      setFuzzProgress({ current: 0, total: payloads.length });
      setReplayMeta({});
      setFuzzResults([]);
      setFuzzSelectedIndex(-1);

      // 🔥 实时批量 fuzz：按用户设置的并发分批提交，后端在批内并发执行，避免 2w payload 变成 2w 个 HTTP 请求
      const effectiveConcurrency = Math.max(1, Math.min(30, Math.floor(Number(fuzzConcurrency) || 1)));
      const results: ReplayFuzzItem[] = [];
      let firstSuccessfulResultApplied = false;
      for (let i = 0; i < payloads.length; i += effectiveConcurrency) {
        const batchPayloads = payloads.slice(i, i + effectiveConcurrency);
        setFuzzProgress({ current: Math.min(i + batchPayloads.length, payloads.length), total: payloads.length });
        try {
          const resp = await authFetch(`${getApiBaseUrl()}/file-leak/replay-fuzz`, {
            method: "POST",
            body: JSON.stringify({
              request_raw: templateRaw,
              default_url: replayDefaultUrl,
              payloads: batchPayloads,
              concurrency: effectiveConcurrency,
              timeout_ms: 15000,
              max_raw_bytes: 32768,
            }),
          });
          const data = await resp.json();
          if (data.code === 200 && Array.isArray(data.data?.results)) {
            const batchResults = data.data.results as ReplayFuzzItem[];
            batchPayloads.forEach((payload, batchIndex) => {
              const item = batchResults[batchIndex] || { payload, error: "结果缺失" };
              results.push(item.payload ? item : { ...item, payload });
            });
          } else {
            batchPayloads.forEach(payload => {
              results.push({
                payload,
                error: data.message || "请求失败",
              });
            });
          }
        } catch (e: any) {
          batchPayloads.forEach(payload => {
            results.push({
              payload,
              error: e?.message || "请求异常",
            });
          });
        }

        // 🔥 实时更新结果列表
        setFuzzResults([...results]);

        // 🔥 自动选中第一条成功的结果
        if (!firstSuccessfulResultApplied) {
          const firstSuccessIndex = results.findIndex(item => !item.error && Boolean(item.response_raw));
          if (firstSuccessIndex >= 0) {
            const item = results[firstSuccessIndex];
            firstSuccessfulResultApplied = true;
            setFuzzSelectedIndex(firstSuccessIndex);
            if (item.request_raw) setReplayReqRaw(item.request_raw);
            if (item.response_raw) setReplayRespRaw(item.response_raw);
            setReplayMeta({
              status: item.status_code,
              duration: item.duration_ms,
              truncated: item.truncated,
              parsedUrl: item.parsed_url,
              error: item.error,
            });
          }
        }
      }
      
      // 保存本次 fuzz 的模板，方便"还原模板"
      setFuzzTemplateRaw(templateRaw);
      // 保存到历史记录
      const session: FuzzSession = {
        id: Date.now().toString(),
        createdAt: Date.now(),
        template: templateRaw,
        payloadCount: payloads.length,
        results,
      };
      setFuzzSessions(prev => [session, ...prev].slice(0, 50));
    } catch (e: any) {
      setReplayMeta({ error: e?.message || "Fuzz异常" });
    } finally {
      setFuzzRunning(false);
      setFuzzProgress({ current: 0, total: 0 });
    }
  };
  
  const t = {
    urlsPlaceholder: "输入目标 URL，每行一条\n例如: https://example.com",
    scanButton: "开始扫描",
    clearButton: "清空",
    exportButton: "导出",
    scanning: "扫描中",
    results: "结果",
    noResults: "暂无结果",
    engineConfig: "扫描配置",
    scanModes: "扫描模式",
    wayback: "历史快照",
    crawler: "页面爬取",
    smartDict: "智能字典",
    backup: "备份文件",
    headless: "浏览器渲染",
    maxDepth: "深度",
    concurrency: "并发",
    requestTimeout: "超时(秒)",
    excludeFilter: "排除后缀",
    excludeFilterPlaceholder: "例如: .html,.png,.css",
    customDict: "自定义字典",
    customDictPlaceholder: "每行一个路径\n例如:\n/admin.php\n/config.json\n/backup.sql",
    addDict: "加入字典",
    dictCategory: "字典分类",
  };

  const categoryOptions = [
    { value: "config", label: "配置文件" },
    { value: "backup", label: "备份文件" },
    { value: "source", label: "源码泄露" },
    { value: "log", label: "日志文件" },
    { value: "sensitive", label: "敏感文档" },
    { value: "apikey", label: "API 密钥" },
    { value: "admin", label: "管理后台" },
    { value: "custom", label: "自定义" },
  ];

  const isTerminalTaskStatus = (status?: string) =>
    status === 'completed' || status === 'stopped' || status === 'failed' || status === 'cancelled' || status === 'canceled';
  const isActiveTaskStatus = (status?: string) =>
    status === 'pending' || status === 'running' || status === 'stopping';
  const effectiveLoading = loading && !isTerminalTaskStatus(taskStatus);
  const scanButtonLabel =
    taskStatus === 'stopping' ? '停止中' :
    taskStatus === 'stopped' ? '已停止' :
    effectiveLoading ? t.scanning : t.scanButton;

  useEffect(() => {
    resultsRef.current = results;
  }, [results]);

  useEffect(() => {
    if (taskId && isActiveTaskStatus(taskStatus)) {
      activeTaskIdRef.current = taskId;
    } else if (!taskId || isTerminalTaskStatus(taskStatus)) {
      activeTaskIdRef.current = null;
    }
  }, [taskId, taskStatus]);

  useEffect(() => {
    if (!taskIdMeta.hydrated || !taskStatusMeta.hydrated || restoredResultsRef.current) return;
    restoredResultsRef.current = true;

    const restoreResults = async () => {
      let restored: FileLeakResult[] = [];
      if (taskId && isActiveTaskStatus(taskStatus)) {
        const chunks = await resultPersistence.loadChunks(taskId);
        if (chunks.length > 0) {
          restored = mergeFileLeakResults([], chunks).next;
        }
      }

      if (restored.length === 0) {
        restored = await resultPersistence.loadFinal(taskId || undefined);
      }

      if (restored.length === 0) {
        // 兼容迁移前的旧缓存，避免升级后历史输出直接消失。
        restored = (await persistentGet<FileLeakResult[]>('yokan:file-leak:results')) ?? [];
      }

      if (restored.length > 0) {
        resultsRef.current = restored;
        setResults(restored);
        if (taskId && lastResultIdRef.current === 0) {
          lastResultIdRef.current = restored.reduce((max, item) => Math.max(max, Number(item.id || 0)), 0);
        }
      }
    };

    restoreResults().catch(() => {});
  }, [resultPersistence.loadChunks, resultPersistence.loadFinal, taskId, taskIdMeta.hydrated, taskStatus, taskStatusMeta.hydrated]);

  const fetchRuntimeEvents = useCallback(async (tid: number) => {
    if (!activeTaskIdRef.current || activeTaskIdRef.current !== tid) {
      return;
    }
    if (runtimeFetchInFlightRef.current) {
      return;
    }
    runtimeFetchInFlightRef.current = true;
    const eventsSince = runtimeEventOffsetRef.current;
    try {
      const params = new URLSearchParams({
        events_since: eventsSince.toString(),
        limit: "200",
      });
      const response = await authFetch(`${getApiBaseUrl()}/tasks/${tid}/runtime?${params.toString()}`);
      if (!response.ok) {
        return;
      }

      const data = await response.json();
      if (!activeTaskIdRef.current || activeTaskIdRef.current !== tid) {
        return;
      }
      const normalizedEvents = Array.isArray(data.events)
        ? (data.events as unknown[]).map(normalizeRuntimeEvent).filter((event): event is RuntimeEvent => Boolean(event))
        : [];
      const eventTotal = Number(data.event_total ?? 0);

      if (normalizedEvents.length > 0) {
        setRuntimeEvents((prev) => [...prev, ...normalizedEvents].slice(-FILE_LEAK_RUNTIME_EVENT_LIMIT));
        runtimeEventOffsetRef.current = Math.max(
          runtimeEventOffsetRef.current,
          eventsSince + normalizedEvents.length,
        );
      } else if (eventTotal > runtimeEventOffsetRef.current) {
        runtimeEventOffsetRef.current = eventTotal;
      }

      if (typeof data.status === "string" && data.status) {
        const nextStatus = data.status;
        setTaskStatus(nextStatus);
        void persistentSet('yokan:file-leak:taskStatus', nextStatus);
        if (isTerminalTaskStatus(nextStatus)) {
          activeTaskIdRef.current = null;
          setLoading(false);
          void resultPersistence.saveFinal(resultsRef.current, tid);
          if (pollingIntervalRef.current) {
            clearInterval(pollingIntervalRef.current);
            pollingIntervalRef.current = null;
          }
          if (taskManagerIdRef.current) {
            updateTask(taskManagerIdRef.current, {
              status: nextStatus === 'completed' ? TaskStatus.COMPLETED : (nextStatus === 'stopped' || nextStatus === 'cancelled' || nextStatus === 'canceled' ? TaskStatus.CANCELLED : TaskStatus.FAILED),
              progress: 100,
              metadata: { route: '/misc-tools/file-leak', summary: nextStatus === 'completed' ? '扫描完成' : (nextStatus === 'failed' ? '扫描失败' : '扫描已中止') },
            });
          }
        }
      }
    } catch (error) {
      console.error("❌ [文件泄露] 实时输出拉取异常:", error);
    } finally {
      runtimeFetchInFlightRef.current = false;
    }
  }, [resultPersistence.saveFinal, setLoading, setTaskStatus, updateTask]);

  // 🔥 增量拉取结果
  const fetchIncrementalResults = useCallback(async (tid: number) => {
    if (!activeTaskIdRef.current || activeTaskIdRef.current !== tid) {
      return;
    }
    if (incrementalFetchInFlightRef.current) {
      return;
    }
    incrementalFetchInFlightRef.current = true;
    try {
      const params = new URLSearchParams({
        limit: FILE_LEAK_INCREMENTAL_LIMIT.toString(),
        after_id: lastResultIdRef.current.toString(),
        since: lastSinceRef.current.toString(),
      });

      const response = await authFetch(
        `${getApiBaseUrl()}/file-leak/tasks/${tid}/results?${params.toString()}`
      );

      if (!response.ok) {
        console.error('❌ [文件泄露] 增量拉取失败:', response.status);
        if (response.status === 404) {
          const missingTaskEvent: RuntimeEvent = {
            type: "log",
            level: "error",
            stage: "results",
            message: `结果任务 #${tid} 不存在或已过期，已停止本地轮询；请重新启动文件泄漏扫描`,
            timestamp: Date.now(),
          };
          setRuntimeEvents((prev) => [...prev, missingTaskEvent].slice(-FILE_LEAK_RUNTIME_EVENT_LIMIT));
          activeTaskIdRef.current = null;
          setTaskStatus("failed");
          setLoading(false);
          void persistentSet('yokan:file-leak:taskStatus', 'failed');
          if (pollingIntervalRef.current) {
            clearInterval(pollingIntervalRef.current);
            pollingIntervalRef.current = null;
          }
        }
        return;
      }

      const data = await response.json();
      if (!activeTaskIdRef.current || activeTaskIdRef.current !== tid) {
        return;
      }
      
      if (data.code === 200 && data.data) {
        const newResults = (data.data.results || []) as FileLeakResult[];
        const nextSince = data.data.next_since || Date.now();
        const nextId = Number(data.data.next_id || 0);
        const hasMore = Boolean(data.data.has_more);
        const status = data.data.task_status || '';

        console.log(`✅ [文件泄露] 增量拉取: ${newResults.length} 条新结果, 状态: ${status}, hasMore=${hasMore}`);

        if (newResults.length > 0) {
          const { next, added } = mergeFileLeakResults(resultsRef.current, newResults);
          if (added.length > 0) {
            console.log(`📝 [文件泄露] 添加 ${added.length} 条新结果`);
            resultPersistence.appendChunk(added, tid);
            resultsRef.current = next;
            setResults(next);
          }
        }

        const maxReturnedId = newResults.reduce((max, item) => Math.max(max, Number(item.id || 0)), 0);
        lastResultIdRef.current = Math.max(lastResultIdRef.current, nextId, maxReturnedId);
        lastSinceRef.current = nextSince;
        setTaskStatus(status);
        if (status) {
          void persistentSet('yokan:file-leak:taskStatus', status);
        }

        if (hasMore) {
          window.setTimeout(() => {
            if (activeTaskIdRef.current === tid) {
              void fetchIncrementalResults(tid);
            }
          }, 120);
          return;
        }

        // 如果任务完成或停止，停止轮询
        if (isTerminalTaskStatus(status)) {
          console.log(`✅ [文件泄露] 扫描已${status === 'completed' ? '完成' : (status === 'failed' ? '失败' : '中止')}，停止轮询`);
          activeTaskIdRef.current = null;
          await resultPersistence.saveFinal(resultsRef.current, tid);
          setLoading(false);
          if (pollingIntervalRef.current) {
            clearInterval(pollingIntervalRef.current);
            pollingIntervalRef.current = null;
          }
          // 更新全局任务监控
          if (taskManagerIdRef.current) {
            updateTask(taskManagerIdRef.current, {
              status: status === 'completed' ? TaskStatus.COMPLETED : TaskStatus.FAILED,
              progress: 100,
              metadata: { route: '/misc-tools/file-leak', summary: status === 'completed' ? `扫描完成` : (status === 'failed' ? `扫描失败` : `扫描已中止`) },
            });
          }
          
          // 🔥 自动加载路由/端点数据（用于在没有结果时显示）
          console.log('🔄 [文件泄露] 自动加载路由/端点数据...');
          try {
            const routesResponse = await authFetch(
              `${getApiBaseUrl()}/file-leak/tasks/${tid}/routes`
            );
            const routesData = await routesResponse.json();
            if (routesData.code === 200 && routesData.data?.routes) {
              console.log(`✅ [文件泄露] 发现路由: ${routesData.data.routes.length} 条`);
              setDiscoveredRoutes(routesData.data.routes.map((r: DiscoveredRoute) => ({ ...r, path: cleanRoutePath(r.path) })));
            }
          } catch (err) {
            console.error('❌ [文件泄露] 加载路由失败:', err);
          }
        }
      }
    } catch (error) {
      console.error('❌ [文件泄露] 增量拉取异常:', error);
    } finally {
      incrementalFetchInFlightRef.current = false;
    }
  }, [resultPersistence.appendChunk, resultPersistence.saveFinal, updateTask, setTaskStatus, setLoading, setDiscoveredRoutes]);

  // 🔥 处理 URL：仅做轻量规范化，保留用户输入的路径。
  // 子目录部署（如 https://example.com/app/）需要路径前缀参与后端智能拼接，不能静默截断成根域名。
  const processUrls = (urls: string[]): string[] => {
    return urls.map(url => {
      const trimmed = url.trim();
      try {
        const urlObj = new URL(trimmed);
        urlObj.hash = "";
        return urlObj.toString();
      } catch (e) {
        // 如果都解析失败，返回原 URL，让后端按原样校验/处理。
        return trimmed;
      }
    });
  };

  // 🔥 获取敏感信息
  const fetchSensitiveInfo = async (tid?: number) => {
    const targetTaskId = tid || taskId;
    if (!targetTaskId) return;
    setSensitiveInfoLoading(true);
    try {
      const categoryParam = sensitiveInfoCategory !== "all" ? `&category=${sensitiveInfoCategory}` : "";
      const resp = await authFetch(`${getApiBaseUrl()}/file-leak/tasks/${targetTaskId}/sensitive-info?_=${Date.now()}${categoryParam}`);
      const data = await resp.json();
      if (data.code === 200 && data.data) {
        setSensitiveInfoResults(data.data.results || []);
        setSensitiveRiskStats(data.data.risk_stats || {});
      }
    } catch (e) {
      console.error("获取敏感信息失败:", e);
    } finally {
      setSensitiveInfoLoading(false);
    }
  };

  // 🔥 启动扫描
  const startScan = async () => {
    const urlList = state.urls.split("\n").map(u => u.trim()).filter(u => u.length > 0);
    
    if (urlList.length === 0) {
      alert(isZh ? "请输入至少一个有效URL" : "Please enter at least one valid URL");
      return;
    }

    // 🔥 处理 URL：保留路径前缀，避免子目录部署站点被扫成根域名
    const processedUrls = processUrls(urlList);
    const previousTaskId = activeTaskIdRef.current || (taskId && isActiveTaskStatus(taskStatus) ? taskId : null);
    activeTaskIdRef.current = null;
    if (pollingIntervalRef.current) {
      clearInterval(pollingIntervalRef.current);
      pollingIntervalRef.current = null;
    }
    if (previousTaskId) {
      void authFetch(`${getApiBaseUrl()}/file-leak/tasks/${previousTaskId}/stop`, { method: 'POST' }).catch(() => {});
    }

    setLoading(true);
    setResults([]);
    resultsRef.current = [];
    void resultPersistence.clearAll();
    setCurrentPage(1);
    setTaskId(null);
    setTaskStatus('');
    lastSinceRef.current = 0;
    lastResultIdRef.current = 0;
    runtimeEventOffsetRef.current = 0;
    setRuntimeEvents([]);

    try {
      const response = await authFetch(`${getApiBaseUrl()}/file-leak/scan`, {
        method: "POST",
        body: JSON.stringify({
          urls: processedUrls,
          scan_modes: state.config.scan_modes,
          max_depth: state.config.max_depth,
          concurrency: state.config.concurrency,
          request_timeout: state.config.request_timeout,
          verify_files: true,
          custom_dict: state.config.custom_dict,
          dict_category: state.dictCategory,
          exclude_extensions: state.config.exclude_extensions,
          exclude_status_codes: state.config.exclude_status_codes,
          enable_ai_filter: state.config.enable_ai_filter,
          custom_headers: state.config.custom_headers || undefined,  // 🔥 自定义请求头
          base_api_path: state.config.base_api_path || undefined,    // 🔥 Base API 路径
        }),
      });
      
      const data = await response.json();
      
      if (data.code === 200 && data.data) {
        const tid = data.data.task_id;
        console.log(`🚀 [文件泄露] 扫描任务已启动，task_id: ${tid}`);
        activeTaskIdRef.current = tid;
        setTaskId(tid);
        void persistentSet('yokan:file-leak:lastTaskId', tid);
        const nextStatus = data.data.status || 'pending';
        setTaskStatus(nextStatus);
        void persistentSet('yokan:file-leak:taskStatus', nextStatus);
        taskManagerIdRef.current = addTask({
          name: '文件泄露扫描',
          type: 'file-leak',
          metadata: { route: '/misc-tools/file-leak', backendTaskId: tid, taskId: tid },
        });

        // 立即拉取一次
        setTimeout(() => {
          void fetchRuntimeEvents(tid);
          fetchIncrementalResults(tid);
        }, 1000);
      } else {
        const detail = data.error ? `${data.message || (isZh ? "扫描失败" : "Scan failed")}: ${data.error}` : (data.message || (isZh ? "扫描失败" : "Scan failed"));
        alert(detail);
        setLoading(false);
      }
    } catch (error: any) {
      setLoading(false);
      const detail = error?.message ? `${isZh ? "请求失败" : "Request failed"}: ${error.message}` : (isZh ? "请求失败，请检查后端服务" : "Request failed, please check backend service");
      alert(detail);
    }
  };

  // 🔥 停止扫描任务
  const stopScan = async () => {
    const currentTaskId = activeTaskIdRef.current || taskId;
    if (!currentTaskId) return;
    activeTaskIdRef.current = null;
    setLoading(false);
    setTaskStatus('stopped');
    setTaskId(null);
    void persistentSet('yokan:file-leak:taskStatus', 'stopped');
    void persistentSet('yokan:file-leak:lastTaskId', null);
    void resultPersistence.saveFinal(resultsRef.current, currentTaskId);
    if (pollingIntervalRef.current) {
      clearInterval(pollingIntervalRef.current);
      pollingIntervalRef.current = null;
    }
    if (taskManagerIdRef.current) {
      updateTask(taskManagerIdRef.current, {
        status: TaskStatus.CANCELLED,
        progress: 100,
        metadata: { route: '/misc-tools/file-leak', summary: '扫描已中止' },
      });
    }
    try {
      const response = await authFetch(`${getApiBaseUrl()}/file-leak/tasks/${currentTaskId}/stop`, {
        method: 'POST',
      });
      const data = await response.json();
      if (data.code === 200) {
        console.log('⏹️ [文件泄露] 已发送停止信号');
      }
    } catch (err) {
      console.error('❌ [文件泄露] 停止失败:', err);
    }
  };

  // 🔥 定时增量拉取（扫描进行中时）
  useEffect(() => {
    if (!taskId || isTerminalTaskStatus(taskStatus)) {
      if (pollingIntervalRef.current) {
        clearInterval(pollingIntervalRef.current);
        pollingIntervalRef.current = null;
      }
      return;
    }

    // 🔥 恢复 loading 状态（页面刷新后 taskStatus 从 IndexedDB 恢复为 running，但 loading 丢失）
    if (isActiveTaskStatus(taskStatus)) {
      setLoading(true);
    }

    pollingIntervalRef.current = setInterval(() => {
      void fetchRuntimeEvents(taskId);
      fetchIncrementalResults(taskId);
    }, 2000);

    return () => {
      if (pollingIntervalRef.current) {
        clearInterval(pollingIntervalRef.current);
        pollingIntervalRef.current = null;
      }
    };
  }, [taskId, taskStatus, fetchIncrementalResults, fetchRuntimeEvents]);

  // 🔥 组件卸载时清理
  useEffect(() => {
    const migrationKey = "yokan:file-leak:packer-defaults-v1";
    if (typeof window !== "undefined" && window.localStorage.getItem(migrationKey) === "1") {
      return;
    }
    const missingDefaultModes = DEFAULT_SCAN_MODES.filter(mode => !state.config.scan_modes.includes(mode));
    if (missingDefaultModes.length > 0) {
      updateField('config', {
        ...state.config,
        scan_modes: [...state.config.scan_modes, ...missingDefaultModes],
      });
    }
    if (typeof window !== "undefined") {
      window.localStorage.setItem(migrationKey, "1");
    }
    // 只在挂载后补齐一次旧持久化配置，不覆盖用户后续手动关闭的模式。
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    return () => {
      if (pollingIntervalRef.current) {
        clearInterval(pollingIntervalRef.current);
      }
    };
  }, []);

  // 页面切走再回来时，结果已从 IndexedDB 恢复；用已持久化的最大 id 恢复增量游标，
  // 避免大任务从头拉取导致前端卡顿/重复持久化。
  useEffect(() => {
    if (!taskId || results.length === 0 || lastResultIdRef.current > 0) {
      return;
    }
    lastResultIdRef.current = results.reduce((max, item) => Math.max(max, Number(item.id || 0)), 0);
  }, [taskId, results]);

  const exportResults = () => {
    if (results.length === 0) {
      alert(isZh ? "没有可导出的结果" : "No results to export");
      return;
    }

    const csv = [
      ["完整URL", "路径", "来源", "状态码", "大小", "AI注释", "分类", "风险等级", "推断参数"].join(","),
      ...results.map(r => [
        `"${r.full_url}"`,
        `"${r.file_path}"`,
        r.source,
        r.status_code,
        r.content_size || "-",
        `"${(r.ai_comment || '').replace(/"/g, '""')}"`,
        r.path_category || "-",
        r.ai_risk_level || "-",
        `"${(r.inferred_params || '').replace(/"/g, '""')}"`
      ].join(","))
    ].join("\n");

    const blob = new Blob(["\ufeff" + csv], { type: "text/csv;charset=utf-8;" });
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = `file-leak-scan-${new Date().toISOString().slice(0,10)}.csv`;
    link.click();
  };

  // 🔥 获取历史任务列表
  const fetchHistoryTasks = async (includeHidden = includeHiddenTasks) => {
    setLoadingHistory(true);
    try {
      const response = await authFetch(
        `${getApiBaseUrl()}/file-leak/tasks?page=1&page_size=50&include_hidden=${includeHidden ? 'true' : 'false'}`
      );
      const data = await response.json();
      if (data.code === 200 && data.data?.tasks) {
        setHistoryTasks(data.data.tasks);
      }
    } catch (error) {
      console.error('获取历史任务失败:', error);
    } finally {
      setLoadingHistory(false);
    }
  };

  // 🔥 加载选中任务的结果
  const loadSelectedTaskResults = async () => {
    if (selectedTaskIds.length === 0) {
      alert(isZh ? "请选择至少一个任务" : "Please select at least one task");
      return;
    }
    
    setLoading(true);
    setResults([]);
    resultsRef.current = [];
    setHistoryModalVisible(false);
    
    try {
      const allResults: FileLeakResult[] = [];
      const truncatedTaskIds: number[] = [];
      
      for (const tid of selectedTaskIds) {
        let afterId = 0;
        let guard = 0;
        let keepLoading = true;
        while (keepLoading && guard < 200) {
          guard += 1;
          const response = await authFetch(
            `${getApiBaseUrl()}/file-leak/tasks/${tid}/results?limit=${FILE_LEAK_HISTORY_PAGE_LIMIT}&after_id=${afterId}`
          );
          const data = await response.json();
          if (data.code !== 200 || !data.data?.results) {
            break;
          }
          const batch = data.data.results as FileLeakResult[];
          allResults.push(...batch);
          if (typeof data.data.total_count === 'number') {
            setHistoryTasks(prev => prev.map((task: any) => task.id === tid ? { ...task, verified_paths: data.data.total_count } : task));
          }
          const nextId = Number(data.data.next_id || 0);
          const maxBatchId = batch.reduce((max, item) => Math.max(max, Number(item.id || 0)), 0);
          const advancedId = Math.max(afterId, nextId, maxBatchId);
          keepLoading = Boolean(data.data.has_more) && advancedId > afterId;
          afterId = advancedId;
        }
        if (keepLoading && guard >= 200) {
          truncatedTaskIds.push(tid);
        }
      }
      
      // 去重
      const uniqueResults = allResults.filter((r, i, arr) => 
        arr.findIndex(x => x.full_url === r.full_url) === i
      );
      
      setResults(uniqueResults);
      resultsRef.current = uniqueResults;
      setCurrentPage(1);
      
      // 🔥 设置 taskId 为第一个选中的任务（用于获取路由/端点）
      if (selectedTaskIds.length > 0) {
        setTaskId(selectedTaskIds[0]);
        lastResultIdRef.current = uniqueResults.reduce((max, item) => Math.max(max, Number(item.id || 0)), 0);
        runtimeEventOffsetRef.current = 0;
        setRuntimeEvents([]);
        void fetchRuntimeEvents(selectedTaskIds[0]);
        void resultPersistence.saveFinal(uniqueResults, selectedTaskIds[0]);
      }
      if (truncatedTaskIds.length > 0) {
        alert(
          isZh
            ? `任务 ${truncatedTaskIds.join(', ')} 结果过多，本次已加载前 ${FILE_LEAK_HISTORY_PAGE_LIMIT * 200} 条，请缩小任务范围或使用导出功能。`
            : `Tasks ${truncatedTaskIds.join(', ')} have too many results. Loaded the first ${FILE_LEAK_HISTORY_PAGE_LIMIT * 200} rows; narrow the selection or export instead.`
        );
      }
    } catch (error) {
      console.error('加载任务结果失败:', error);
      alert(isZh ? "加载失败" : "Load failed");
    } finally {
      setLoading(false);
    }
  };

  // 🔥 删除选中的任务
  const deleteSelectedTasks = async () => {
    if (selectedTaskIds.length === 0) {
      alert(isZh ? "请选择要删除的任务" : "Please select tasks to delete");
      return;
    }
    
    if (!confirm(isZh ? `确定删除 ${selectedTaskIds.length} 个任务？` : `Delete ${selectedTaskIds.length} tasks?`)) {
      return;
    }
    
    try {
      const response = await authFetch(`${getApiBaseUrl()}/file-leak/tasks/batch-delete`, {
        method: 'POST',
        body: JSON.stringify({ task_ids: selectedTaskIds }),
      });
      const data = await response.json();
      if (data.code === 200) {
        setSelectedTaskIds([]);
        fetchHistoryTasks();
      } else {
        alert(data.message || '删除失败');
      }
    } catch (error) {
      console.error('删除任务失败:', error);
      alert(isZh ? "删除失败" : "Delete failed");
    }
  };

  // 🔥 打开历史任务弹窗
  const openHistoryModal = () => {
    setHistoryModalVisible(true);
    setSelectedTaskIds([]);
    fetchHistoryTasks();
  };

  // 🔥 获取发现的路由/端点
  const fetchDiscoveredRoutes = async () => {
    if (!taskId) {
      alert(isZh ? "请先执行扫描任务" : "Please run a scan first");
      return;
    }
    
    setLoadingRoutes(true);
    setRoutesModalVisible(true);
    
    try {
      const response = await authFetch(
        `${getApiBaseUrl()}/file-leak/tasks/${taskId}/routes`
      );
      const data = await response.json();
      if (data.code === 200 && data.data?.routes) {
        setDiscoveredRoutes(data.data.routes.map((r: DiscoveredRoute) => ({ ...r, path: cleanRoutePath(r.path) })));
      } else {
        setDiscoveredRoutes([]);
      }
    } catch (error) {
      console.error('获取路由失败:', error);
      setDiscoveredRoutes([]);
    } finally {
      setLoadingRoutes(false);
    }
  };

  // 🔥 通用复制到剪贴板（带降级方案）
  const safeCopyToClipboard = async (text: string, successMessage: string) => {
    if (!text) {
      alert(isZh ? "没有可复制的内容" : "No content to copy");
      return;
    }
    try {
      if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text);
      } else {
        const textarea = document.createElement('textarea');
        textarea.value = text;
        textarea.style.position = 'fixed';
        textarea.style.opacity = '0';
        document.body.appendChild(textarea);
        textarea.select();
        document.execCommand('copy');
        document.body.removeChild(textarea);
      }
      alert(successMessage);
    } catch (err) {
      console.error('复制到剪贴板失败:', err);
      alert(isZh ? "复制失败，请手动复制" : "Copy failed, please copy manually");
    }
  };

  // 🔥 复制路由到剪贴板
  const copyRoutesToClipboard = (onlyPaths: boolean = false) => {
    const filtered = routesFilter 
      ? discoveredRoutes.filter(r =>
          r.path.toLowerCase().includes(routesFilter.toLowerCase()) ||
          r.source.toLowerCase().includes(routesFilter.toLowerCase()) ||
          (r.source_url || "").toLowerCase().includes(routesFilter.toLowerCase()) ||
          (r.evidence_type || "").toLowerCase().includes(routesFilter.toLowerCase())
        )
      : discoveredRoutes;
    
    const text = onlyPaths 
      ? filtered.map(r => r.path).join('\n')
      : filtered.map(r => `${r.path}\t${r.source}\t${r.evidence_type || ""}\t${r.source_url || ""}`).join('\n');
    
    const msg = isZh
      ? `已复制 ${filtered.length} 条路由`
      : `Copied ${filtered.length} routes`;

    // 不需要等待结果，点击即发起复制
    safeCopyToClipboard(text, msg);
  };

  // 🔥 AI Fuzz 生成
  const generateAiFuzz = async (forceRegenerate = false) => {
    // 如果已有结果且不是强制重新生成，直接显示模态框
    if (!forceRegenerate && aiFuzzResults.length > 0) {
      setAiFuzzModalVisible(true);
      return;
    }
    
    if (discoveredRoutes.length === 0) {
      alert(isZh ? "没有可用的路由进行Fuzz" : "No routes available for Fuzz");
      return;
    }
    
    setAiFuzzLoading(true);
    try {
      const routes = discoveredRoutes.map(r => r.path);
      const response = await authFetch(`${getApiBaseUrl()}/file-leak/ai-fuzz`, {
        method: 'POST',
        body: JSON.stringify({ routes, task_id: taskId }),
      });
      
      const data = await response.json();
      if (data.code === 200 && data.data) {
        setAiFuzzResults(data.data.results || []);
        setAiFuzzModalVisible(true);
        console.log(`✅ AI Fuzz 生成完成: ${data.data.total_paths} 条路径`);
      } else {
        alert(data.message || (isZh ? "生成失败" : "Generation failed"));
      }
    } catch (error) {
      console.error('AI Fuzz 生成失败:', error);
      alert(isZh ? "AI Fuzz 生成失败" : "AI Fuzz generation failed");
    } finally {
      setAiFuzzLoading(false);
    }
  };

  // 🔥 将AI Fuzz结果添加到自定义字典
  const addFuzzToDict = () => {
    const allPaths = aiFuzzResults.flatMap(r => r.generated_paths);
    if (allPaths.length === 0) {
      alert(isZh ? "没有可添加的路径" : "No paths to add");
      return;
    }
    
    // 去重并添加到自定义字典
    const existingPaths = new Set(state.config.custom_dict);
    const newPaths = allPaths.filter(p => !existingPaths.has(p));
    
    if (newPaths.length === 0) {
      alert(isZh ? "所有路径已存在于字典中" : "All paths already exist in dictionary");
      return;
    }
    
    updateField('config', { 
      ...state.config, 
      custom_dict: [...state.config.custom_dict, ...newPaths] 
    });
    alert(isZh ? `已添加 ${newPaths.length} 条路径到自定义字典` : `Added ${newPaths.length} paths to custom dictionary`);
    setAiFuzzModalVisible(false);
  };

  // 🔥 复制AI Fuzz结果
  const copyFuzzPaths = () => {
    const allPaths = aiFuzzResults.flatMap(r => r.generated_paths);
    const text = allPaths.join('\n');
    const msg = isZh
      ? `已复制 ${allPaths.length} 条路径`
      : `Copied ${allPaths.length} paths`;
    safeCopyToClipboard(text, msg);
  };

  const toggleScanMode = (mode: string) => {
    const newModes = state.config.scan_modes.includes(mode)
      ? state.config.scan_modes.filter(m => m !== mode)
      : [...state.config.scan_modes, mode];
    updateField('config', { ...state.config, scan_modes: newModes });
  };

  const addCustomDict = () => {
    const paths = state.customDictInput
      .split("\n")
      .map(p => p.trim())
      .filter(p => p.length > 0 && p.startsWith("/"));
    
    if (paths.length === 0) {
      alert(isZh ? "请输入有效的路径（必须以/开头）" : "Please enter valid paths (must start with /)");
      return;
    }

    updateField('config', { ...state.config, custom_dict: [...state.config.custom_dict, ...paths] });
    updateField('customDictInput', '');
    alert(isZh ? `已添加 ${paths.length} 条路径` : `Added ${paths.length} paths`);
  };

  const handleExtensionInputChange = (value: string) => {
    updateField('extensionFilterInput', value);
    const parsed = parseExtensionInput(value);
    updateField('config', { ...state.config, exclude_extensions: parsed });
  };

  const handleSourceFilterChange = (source: string) => {
    setSourceFilter(source);
    setCurrentPage(1); // 切换来源时重置页码
  };

  // 🔥 对结果进行排序
  const sortedResults = useMemo(() => [...results].sort((a, b) => {
    if (sortBy === 'size_desc') {
      return (b.content_size || 0) - (a.content_size || 0);
    } else if (sortBy === 'size_asc') {
      return (a.content_size || 0) - (b.content_size || 0);
    }
    // 默认按来源优先级排序：redirect_chain > crawler > wayback > headless > smart_dict > backup > inferred
    const sourcePriority: Record<string, number> = {
      'redirect_chain': 0,  // 🔥 重定向链路径优先级最高
      'js_redirect': 0,     // 🔥 JS重定向发现的路径
      'crawler': 1,
      'wayback': 2,
      'headless_route': 3,
      'headless_network': 4,
      'headless_api': 5,
      'headless_redirect': 3, // 🔥 Headless重定向
      'js_route': 5,
      'js_analyzer': 5,
      'sourcemap_route': 5,
      'smart_dict': 6,
      'backup': 7,
    };
    const aPriority = sourcePriority[a.source] || (a.source.startsWith('inferred') ? 8 : 9);
    const bPriority = sourcePriority[b.source] || (b.source.startsWith('inferred') ? 8 : 9);
    
    if (aPriority !== bPriority) {
      return aPriority - bPriority;
    }
    // 同来源按长度降序
    return (b.content_size || 0) - (a.content_size || 0);
  }), [results, sortBy]);

  const filteredResults = useMemo(() => sourceFilter === "all"
    ? sortedResults 
    : sortedResults.filter(r => r.source === sourceFilter), [sortedResults, sourceFilter]);

  // 分页逻辑
  const totalPages = Math.ceil(filteredResults.length / pageSize);
  const startIndex = (currentPage - 1) * pageSize;
  const endIndex = startIndex + pageSize;
  const paginatedResults = filteredResults.slice(startIndex, endIndex);

  const sourceCounts = useMemo(() => results.reduce((acc, r) => {
    acc[r.source] = (acc[r.source] || 0) + 1;
    return acc;
  }, {} as Record<string, number>), [results]);
  const targetCount = state.urls
    .split(/[\n,]+/)
    .map((item) => item.trim())
    .filter(Boolean).length;
  const latestRuntimeEvent = runtimeEvents.length > 0 ? runtimeEvents[runtimeEvents.length - 1] : null;
  const visibleRuntimeEvents = runtimeEvents.slice(-FILE_LEAK_RUNTIME_RENDER_LIMIT);
  const shellActionClass = "misc-action-button misc-fileleak-button";
  const primaryActionClass = "misc-action-button misc-action-button-primary misc-fileleak-button";
  const dangerActionClass = "misc-action-button misc-action-button-danger misc-fileleak-button";
  const secondaryActionClass = "misc-action-button misc-fileleak-button";
  const filterButtonClass = (active: boolean) =>
    active ? "misc-filter-chip misc-fileleak-button active" : "misc-filter-chip misc-fileleak-button";
  const secondaryActionRail = (
    <div className="app-toolbar-cluster file-leak-secondary-actions">
      <button
        onClick={() => setHeadersModalVisible(true)}
        className={shellActionClass}
        title="配置自定义请求头"
      >
        请求头
        {state.config.custom_headers ? <span className="h-1.5 w-1.5 rounded-full bg-green-500" /> : null}
      </button>
      <button
        onClick={() => setBaseApiPathModalVisible(true)}
        className={shellActionClass}
        title="配置接口前缀"
      >
        接口前缀
        {state.config.base_api_path ? <span className="h-1.5 w-1.5 rounded-full bg-green-500" /> : null}
      </button>
      <button onClick={openHistoryModal} className={shellActionClass} title="历史任务">
        历史
      </button>
      <button
        onClick={exportResults}
        disabled={results.length === 0}
        className={shellActionClass}
        title={t.exportButton}
      >
        导出
      </button>
      <button
        onClick={fetchDiscoveredRoutes}
        disabled={!taskId}
        className={shellActionClass}
        title="站点路由"
      >
        路由
      </button>
      <button
        onClick={() => {
          setSensitiveInfoVisible(true);
          fetchSensitiveInfo();
        }}
        disabled={!taskId}
        className={shellActionClass}
        title="敏感信息"
      >
        敏感信息
      </button>
    </div>
  );
  const sidebarContent = (
    <div className="tool-pane">
      <div className="tool-pane-header">
        <span className="tool-pane-title">{t.engineConfig}</span>
      </div>
      <div className="tool-pane-body">
        <div className="app-inline-stack">
          <div className="flex items-center gap-2">
            <label
              className="flex flex-1 items-center gap-2 rounded-md border border-gray-200 px-2 py-2 text-sm text-gray-700 dark:border-gray-700 dark:text-gray-200"
              title="分析页面内容"
            >
              <input
                type="checkbox"
                checked={state.config.enable_ai_filter}
                onChange={(e) => updateField('config', { ...state.config, enable_ai_filter: e.target.checked })}
                className="h-4 w-4 rounded text-blue-600"
              />
              <span className="whitespace-nowrap">AI 分析</span>
            </label>

            <label
              className="flex flex-1 items-center gap-2 rounded-md border border-gray-200 px-2 py-2 text-sm text-gray-700 dark:border-gray-700 dark:text-gray-200"
              title="浏览器渲染与网络抓取"
            >
              <input
                type="checkbox"
                checked={state.config.scan_modes.includes("headless")}
                onChange={() => toggleScanMode("headless")}
                className="h-4 w-4 rounded text-blue-600"
              />
              <span className="whitespace-nowrap">{t.headless}</span>
            </label>
          </div>

          <div className="grid grid-cols-2 gap-1.5">
            {[
              { key: "wayback", label: t.wayback },
              { key: "crawler", label: t.crawler },
              { key: "smart_dict", label: t.smartDict },
              { key: "backup", label: t.backup },
            ].map((mode) => (
              <label
                key={mode.key}
                className="flex items-center gap-2 rounded-md border border-transparent px-2 py-1.5 text-sm text-gray-700 transition-colors hover:border-gray-200 hover:bg-gray-50 dark:text-gray-300 dark:hover:border-gray-700 dark:hover:bg-gray-800"
              >
                <input
                  type="checkbox"
                  checked={state.config.scan_modes.includes(mode.key)}
                  onChange={() => toggleScanMode(mode.key)}
                  className="h-4 w-4 rounded text-blue-600"
                />
                <span>{mode.label}</span>
              </label>
            ))}
          </div>

          <div className="space-y-2">
            <div className="grid grid-cols-3 gap-2">
              <div>
                <label className="mb-1 block text-xs text-gray-600 dark:text-gray-400">{t.maxDepth}</label>
                <input
                  type="text"
                  value={state.config.max_depth}
                  onChange={(e) => {
                    const val = e.target.value;
                    if (val === '') { updateField('config', {...state.config, max_depth: '' as any}); return; }
                    const num = parseInt(val);
                    if (!isNaN(num)) updateField('config', {...state.config, max_depth: num});
                  }}
                  onBlur={(e) => {
                    const val = parseInt(e.target.value);
                    if (isNaN(val) || val <= 0) updateField('config', {...state.config, max_depth: 5});
                    else updateField('config', {...state.config, max_depth: Math.min(10, Math.max(1, val))});
                  }}
                  className="misc-plain-input"
                />
              </div>

              <div>
                <label className="mb-1 block text-xs text-gray-600 dark:text-gray-400">{t.concurrency}</label>
                <input
                  type="text"
                  value={state.config.concurrency}
                  onChange={(e) => {
                    const val = e.target.value;
                    if (val === '') { updateField('config', {...state.config, concurrency: '' as any}); return; }
                    const num = parseInt(val);
                    if (!isNaN(num)) updateField('config', {...state.config, concurrency: num});
                  }}
                  onBlur={(e) => {
                    const val = parseInt(e.target.value);
                    if (isNaN(val) || val <= 0) updateField('config', {...state.config, concurrency: 200});
                    else updateField('config', {...state.config, concurrency: Math.min(500, Math.max(1, val))});
                  }}
                  className="misc-plain-input"
                />
              </div>

              <div>
                <label className="mb-1 block text-xs text-gray-600 dark:text-gray-400">{t.requestTimeout}</label>
                <input
                  type="text"
                  value={state.config.request_timeout}
                  onChange={(e) => {
                    const val = e.target.value;
                    if (val === '') { updateField('config', {...state.config, request_timeout: '' as any}); return; }
                    const num = parseInt(val);
                    if (!isNaN(num)) updateField('config', {...state.config, request_timeout: num});
                  }}
                  onBlur={(e) => {
                    const val = parseInt(e.target.value);
                    if (isNaN(val) || val <= 0) updateField('config', {...state.config, request_timeout: 3});
                    else updateField('config', {...state.config, request_timeout: Math.min(30, Math.max(1, val))});
                  }}
                  className="misc-plain-input"
                />
              </div>
            </div>

            <div>
              <label className="mb-1 block text-xs text-gray-600 dark:text-gray-400">{t.excludeFilter}</label>
              <input
                type="text"
                value={state.extensionFilterInput}
                onChange={(e) => handleExtensionInputChange(e.target.value)}
                placeholder={t.excludeFilterPlaceholder}
                className="misc-plain-input"
              />
            </div>

            <div>
              <label className="mb-1 block text-xs text-gray-600 dark:text-gray-400">过滤状态码</label>
              <input
                type="text"
                value={state.statusCodeFilterInput}
                onChange={(e) => {
                  updateField('statusCodeFilterInput', e.target.value);
                  const codes = parseStatusCodesInput(e.target.value);
                  updateField('config', { ...state.config, exclude_status_codes: codes });
                }}
                placeholder="例如: 200,403,500"
                className="misc-plain-input"
              />
            </div>
          </div>

          <div className="border-t border-gray-200 pt-3 dark:border-gray-700">
            <label className="mb-2 block text-xs font-semibold text-gray-700 dark:text-gray-300">
              {t.customDict} {state.config.custom_dict.length > 0 && `(${state.config.custom_dict.length})`}
            </label>

            <div className="mb-2">
              <label className="mb-1 block text-xs text-gray-600 dark:text-gray-400">{t.dictCategory}</label>
              <select
                value={state.dictCategory}
                onChange={(e) => updateField('dictCategory', e.target.value)}
                className="misc-plain-select"
              >
                {categoryOptions.map((cat) => (
                  <option key={cat.value} value={cat.value}>{cat.label}</option>
                ))}
              </select>
            </div>

            <textarea
              value={state.customDictInput}
              onChange={(e) => updateField('customDictInput', e.target.value)}
              placeholder={t.customDictPlaceholder}
              className="misc-plain-textarea compact mb-2"
            />
            <button
              onClick={addCustomDict}
              disabled={!state.customDictInput.trim()}
              className={secondaryActionClass}
            >
              {t.addDict}
            </button>
          </div>
        </div>
      </div>
    </div>
  );


  return (
    <>
      <MiscResultsWorkspace
        title="文件泄露扫描"
        meta={
          <>
            <span>目标 {targetCount}</span>
            <span>结果 {results.length}</span>
            <span>路由 {discoveredRoutes.length}</span>
            <span>{effectiveLoading ? `状态 ${taskStatus || '运行中'}` : `筛选 ${sourceFilter === 'all' ? '全部' : sourceFilter}`}</span>
          </>
        }
        configTitle="文件泄露配置"
        configWidth={460}
        config={sidebarContent}
        className="file-leak-workspace-main"
      >
      <div className="tool-pane misc-results-shell file-leak-results-pane">
        <div className="tool-pane-body file-leak-results-body">
          <div className="app-inline-stack file-leak-results-stack">
            <div className="misc-primary-toolbar file-leak-primary-toolbar">
              <div className="misc-primary-target">
                <span className="misc-primary-label">扫描目标 · {targetCount}</span>
                <textarea
                  value={state.urls}
                  onChange={(e) => updateField('urls', e.target.value)}
                  placeholder={t.urlsPlaceholder}
                  disabled={effectiveLoading}
                  rows={2}
                  className="misc-plain-textarea"
                />
              </div>
              <div className="misc-primary-actions">
                <button onClick={startScan} disabled={effectiveLoading} className={primaryActionClass}>
                  {scanButtonLabel}
                </button>
                {effectiveLoading && (taskStatus === "running" || taskStatus === "pending" || taskStatus === "stopping") ? (
                  <button onClick={stopScan} disabled={taskStatus === "stopping"} className={dangerActionClass}>
                    停止扫描
                  </button>
                ) : null}
                <button
                  onClick={() => updateField('urls', '')}
                  disabled={effectiveLoading}
                  className={secondaryActionClass}
                >
                  {t.clearButton}
                </button>
                <MiscConfigButton />
                {secondaryActionRail}
              </div>
            </div>
            <div className="app-toolbar-cluster rounded-md border border-gray-200 px-2 py-2 dark:border-gray-700">
              <div className="app-toolbar-cluster flex-1">
                {results.length > 0 ? (
                  <>
                    <button
                      onClick={() => handleSourceFilterChange("all")}
                      className={filterButtonClass(sourceFilter === "all")}
                    >
                      全部({results.length})
                    </button>
                    {Object.entries(sourceCounts).map(([source, count]) => (
                      <button
                        key={source}
                        onClick={() => handleSourceFilterChange(source)}
                        className={filterButtonClass(sourceFilter === source)}
                      >
                        {source.length > 8 ? `${source.slice(0, 8)}..` : source}({count})
                      </button>
                    ))}
                  </>
                ) : (
                  <span className="text-xs text-gray-400">{t.noResults}</span>
                )}
                {effectiveLoading && (taskStatus === "running" || taskStatus === "pending" || taskStatus === "stopping") ? (
                  <span className="text-xs text-blue-600 dark:text-blue-400">{taskStatus === "pending" ? "排队中" : taskStatus === "stopping" ? "停止中" : "刷新中"}</span>
                ) : null}
              </div>
              <div className="text-xs text-gray-500 dark:text-gray-400">
                第 {Math.min(currentPage, Math.max(totalPages, 1))}/{Math.max(totalPages, 1)} 页
              </div>
            </div>

            {(taskId || runtimeEvents.length > 0 || effectiveLoading) ? (
              <div className="file-leak-runtime-panel">
                <div className="file-leak-runtime-head">
                  <div className="file-leak-runtime-title">
                    <span>实时输出</span>
                    <span className="file-leak-runtime-status">
                      {taskStatus || (effectiveLoading ? "running" : "idle")}
                    </span>
                  </div>
                  <div className="file-leak-runtime-actions">
                    <span>{runtimeEvents.length} 条</span>
                    <button
                      type="button"
                      onClick={() => {
                        if (taskId) void fetchRuntimeEvents(taskId);
                      }}
                      disabled={!taskId}
                      className="misc-fileleak-button file-leak-runtime-button"
                    >
                      刷新
                    </button>
                    <button
                      type="button"
                      onClick={() => setRuntimeEvents([])}
                      disabled={runtimeEvents.length === 0}
                      className="misc-fileleak-button file-leak-runtime-button"
                    >
                      清空
                    </button>
                  </div>
                </div>
                <div className="file-leak-runtime-latest" title={latestRuntimeEvent?.target || ""}>
                  {latestRuntimeEvent
                    ? latestRuntimeEvent.message
                    : "等待 Worker 推送阶段日志；真实命中进入下方表格，候选路由进入“路由”面板。"}
                </div>
                {visibleRuntimeEvents.length > 0 ? (
                  <ol className="file-leak-runtime-list">
                    {visibleRuntimeEvents.map((event, index) => (
                      <li key={`${event.timestamp || index}-${event.stage || "event"}-${index}`}>
                        <time>{formatRuntimeTimestamp(event.timestamp)}</time>
                        <span className={`file-leak-runtime-level level-${event.level || "info"}`}>
                          {event.stage || event.level || "log"}
                        </span>
                        <span className="file-leak-runtime-message" title={event.target || event.message}>
                          {event.message}
                        </span>
                      </li>
                    ))}
                  </ol>
                ) : null}
              </div>
            ) : null}

            <div className="file-leak-table-region flex flex-1 min-h-0 flex-col overflow-hidden rounded-md border border-gray-200 dark:border-gray-700">
              <div className="file-leak-table-scroll flex-1 overflow-auto">
                <table className="w-full">
                  <thead className="sticky top-0 bg-gray-50 dark:bg-gray-800">
                      <tr>
                        <th className="px-3 py-2 text-left text-xs font-medium text-gray-700 dark:text-gray-300">完整URL</th>
                        <th className="px-3 py-2 text-left text-xs font-medium text-gray-700 dark:text-gray-300">AI分析</th>
                        <th className="px-3 py-2 text-left text-xs font-medium text-gray-700 dark:text-gray-300">
                          <button 
                            onClick={() => setSortBy(sortBy === 'source' ? 'size_desc' : 'source')}
                            className={`hover:text-blue-600 ${sortBy === 'source' ? 'text-blue-600' : ''}`}
                          >
                            来源 {sortBy === 'source' && '▼'}
                          </button>
                        </th>
                        <th className="px-3 py-2 text-left text-xs font-medium text-gray-700 dark:text-gray-300">状态码</th>
                        <th className="px-3 py-2 text-left text-xs font-medium text-gray-700 dark:text-gray-300">
                          <button 
                            onClick={() => setSortBy(sortBy === 'size_desc' ? 'size_asc' : 'size_desc')}
                            className={`hover:text-blue-600 ${sortBy.startsWith('size') ? 'text-blue-600' : ''}`}
                          >
                            长度 {sortBy === 'size_desc' ? '▼' : sortBy === 'size_asc' ? '▲' : ''}
                          </button>
                        </th>
                        <th className="px-3 py-2 text-left text-xs font-medium text-gray-700 dark:text-gray-300">风险</th>
                        <th className="px-3 py-2 text-left text-xs font-medium text-gray-700 dark:text-gray-300">链接</th>
                        <th className="px-3 py-2 text-left text-xs font-medium text-gray-700 dark:text-gray-300">调试</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-gray-200 dark:divide-gray-700">
                      {filteredResults.length === 0 ? (
                        <tr>
                          <td colSpan={8} className="px-3 py-10 text-center">
                            <div className="mx-auto flex max-w-xl flex-col items-center gap-2 text-xs text-gray-500 dark:text-gray-400">
                              <div className="text-sm font-medium text-gray-700 dark:text-gray-200">
                                {effectiveLoading
                                  ? "正在扫描并等待真实泄露结果"
                                  : "暂无验证通过的文件泄露结果"}
                              </div>
                              <div>
                                当前表格只展示真实命中的泄露文件；候选路由/端点会进入“路由”输出面板。
                                {discoveredRoutes.length > 0 ? ` 已发现 ${discoveredRoutes.length} 条候选路由。` : ""}
                              </div>
                              <div className="app-toolbar-cluster justify-center">
                                <button
                                  onClick={fetchDiscoveredRoutes}
                                  disabled={!taskId}
                                  className={secondaryActionClass}
                                  title="查看候选路由/端点输出"
                                >
                                  查看路由输出
                                </button>
                            <button
                              onClick={() => {
                                // 🔥 使用用户输入的第一个URL作为基础URL
                                const urlList = state.urls.split("\n").map(u => u.trim()).filter(u => u.length > 0);
                                const baseUrl = urlList.length > 0 ? urlList[0] : "https://example.com";
                                // 确保baseUrl以/结尾,然后拼接/FUZZ
                                const fullUrl = baseUrl.endsWith('/') ? `${baseUrl}FUZZ` : `${baseUrl}/FUZZ`;
                                openReplayModal(fullUrl);
                              }}
                              className={secondaryActionClass}
                              title="重发与调试"
                            >
                              调试
                            </button>
                              </div>
                            </div>
                          </td>
                        </tr>
                      ) : paginatedResults.map((result, index) => (
                        <tr key={result.id ? `result-${result.id}` : `result-${result.full_url || startIndex + index}`} className="hover:bg-gray-50 dark:hover:bg-gray-700">
                          <td className="px-3 py-2 text-xs text-gray-900 dark:text-white font-mono break-all max-w-xs">
                            <div className="truncate" title={result.full_url}>{result.full_url}</div>
                          </td>
                          <td className="px-3 py-2 text-xs max-w-xs">
                            {result.ai_comment ? (
                              <div className="text-gray-700 dark:text-gray-300" title={result.ai_comment}>
                                {result.ai_comment.length > 40 ? result.ai_comment.slice(0, 40) + '...' : result.ai_comment}
                              </div>
                            ) : (
                              <span className="text-gray-400">-</span>
                            )}
                          </td>
                          <td className="px-3 py-2">
                            <span className={`px-2 py-0.5 text-xs rounded ${
                              result.source === 'redirect_chain' || result.source === 'js_redirect' ? 'bg-red-100 dark:bg-red-900 text-red-800 dark:text-red-200' :
                              result.source === 'crawler' ? 'bg-blue-100 dark:bg-blue-900 text-blue-800 dark:text-blue-200' :
                              result.source === 'wayback' ? 'bg-green-100 dark:bg-green-900 text-green-800 dark:text-green-200' :
                              result.source === 'smart_dict' ? 'bg-purple-100 dark:bg-purple-900 text-purple-800 dark:text-purple-200' :
                              result.source === 'backup' ? 'bg-orange-100 dark:bg-orange-900 text-orange-800 dark:text-orange-200' :
                              result.source.startsWith('headless') ? 'bg-cyan-100 dark:bg-cyan-900 text-cyan-800 dark:text-cyan-200' :
                              'bg-blue-100 dark:bg-blue-900 text-blue-800 dark:text-blue-200'
                            }`}>
                              {result.source === 'redirect_chain' ? '重定向链' : 
                               result.source === 'js_redirect' ? 'JS跳转' : result.source}
                            </span>
                          </td>
                          <td className="px-3 py-2">
                            <span className={`px-2 py-0.5 text-xs rounded font-semibold ${
                              result.status_code === 200 ? "bg-green-100 dark:bg-green-900 text-green-800 dark:text-green-200" :
                              result.status_code === 403 ? "bg-yellow-100 dark:bg-yellow-900 text-yellow-800 dark:text-yellow-200" :
                              "bg-orange-100 dark:bg-orange-900 text-orange-800 dark:text-orange-200"
                            }`}>
                              {result.status_code}
                            </span>
                          </td>
                          <td className="px-3 py-2 text-xs text-gray-600 dark:text-gray-400">
                            {result.content_size > 0 ? (
                              result.content_size >= 1024 * 1024 
                                ? `${(result.content_size / (1024 * 1024)).toFixed(2)} MB`
                                : result.content_size >= 1024 
                                  ? `${(result.content_size / 1024).toFixed(1)} KB`
                                  : `${result.content_size} B`
                            ) : '-'}
                          </td>
                          <td className="px-3 py-2">
                            {result.ai_risk_level ? (
                              <span className={`px-2 py-0.5 text-xs rounded font-semibold ${
                                result.ai_risk_level === 'critical' ? 'bg-red-600 text-white' :
                                result.ai_risk_level === 'high' ? 'bg-red-100 dark:bg-red-900 text-red-800 dark:text-red-200' :
                                result.ai_risk_level === 'medium' ? 'bg-yellow-100 dark:bg-yellow-900 text-yellow-800 dark:text-yellow-200' :
                                result.ai_risk_level === 'low' ? 'bg-green-100 dark:bg-green-900 text-green-800 dark:text-green-200' :
                                'bg-gray-100 dark:bg-gray-700 text-gray-800 dark:text-gray-200'
                              }`}>
                                {result.ai_risk_level === 'critical' ? '严重' :
                                 result.ai_risk_level === 'high' ? '高' :
                                 result.ai_risk_level === 'medium' ? '中' :
                                 result.ai_risk_level === 'low' ? '低' :
                                 result.ai_risk_level === 'info' ? '信息' : result.ai_risk_level}
                              </span>
                            ) : (
                              <span className="text-gray-400">-</span>
                            )}
                          </td>
                          <td className="px-3 py-2">
                            <a
                              href={result.full_url}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="text-blue-600 dark:text-blue-400 hover:underline text-xs"
                            >
                              打开
                            </a>
                          </td>
                          <td className="px-3 py-2">
                            <button
                              onClick={() => openReplayModal(result.full_url)}
                              className={secondaryActionClass}
                              title="重发与调试"
                            >
                              调试
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                    </table>
                  </div>

                  <div className="app-toolbar-cluster file-leak-results-footer justify-between border-t border-gray-200 px-3 py-2 dark:border-gray-700">
                    <div className="flex items-center gap-2 text-sm text-gray-600 dark:text-gray-400">
                      <span>共 {filteredResults.length} 条</span>
                      <select
                        value={pageSize}
                        onChange={e => { setPageSize(Number(e.target.value)); setCurrentPage(1); }}
                        className="text-xs border border-gray-300 dark:border-gray-600 rounded px-1 py-0.5 bg-white dark:bg-gray-700 text-gray-700 dark:text-gray-300"
                      >
                        {[20, 50, 100].map(n => <option key={n} value={n}>{n} 条/页</option>)}
                      </select>
                    </div>
                    {totalPages > 1 && (
                      <div className="flex gap-1">
                        <button onClick={() => setCurrentPage(1)} disabled={currentPage === 1}
                          className={secondaryActionClass}>首页</button>
                        <button onClick={() => setCurrentPage(p => Math.max(1, p - 1))} disabled={currentPage === 1}
                          className={secondaryActionClass}>上一页</button>
                        <span className="px-3 py-1 text-xs text-gray-700 dark:text-gray-300 flex items-center">
                          {currentPage} / {totalPages}
                        </span>
                        <button onClick={() => setCurrentPage(p => Math.min(totalPages, p + 1))} disabled={currentPage === totalPages}
                          className={secondaryActionClass}>下一页</button>
                        <button onClick={() => setCurrentPage(totalPages)} disabled={currentPage === totalPages}
                          className={secondaryActionClass}>末页</button>
                      </div>
                    )}
                  </div>
                </div>
              </div>
            </div>
          </div>
      </MiscResultsWorkspace>

      {typeof window !== 'undefined' && createPortal(
        <>
          {/* 🔥 自定义请求头弹窗 */}
      {headersModalVisible && (
        <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-[1000] p-4">
          <div className="bg-white dark:bg-gray-800 rounded-lg shadow-xl w-full max-w-[500px] max-h-[80vh] overflow-hidden">
            <div className="flex items-center justify-between px-4 py-3 border-b border-gray-200 dark:border-gray-700">
              <h3 className="text-sm font-semibold text-gray-800 dark:text-white">
                🔧 {isZh ? "自定义请求头" : "Custom Headers"}
              </h3>
              <button
                onClick={() => setHeadersModalVisible(false)}
                className="text-gray-500 hover:text-gray-700 dark:text-gray-400 dark:hover:text-gray-200"
              >
                ✕
              </button>
            </div>
            <div className="p-4">
              <p className="text-xs text-gray-500 dark:text-gray-400 mb-3">
                {isZh 
                  ? "添加自定义请求头用于爬虫和文件验证（每行一个，格式：Header-Name: value）。可用于添加认证信息如 Cookie、Authorization 等。" 
                  : "Add custom headers for crawler and file verification (one per line, format: Header-Name: value). Useful for authentication like Cookie, Authorization, etc."}
              </p>
              <textarea
                value={state.config.custom_headers}
                onChange={(e) => updateField('config', {...state.config, custom_headers: e.target.value})}
                placeholder={`Cookie: session=abc123\nAuthorization: Bearer token123\nX-Custom-Header: value`}
                className="w-full px-3 py-2 text-xs font-mono border border-gray-300 dark:border-gray-600 rounded-lg
                         bg-white dark:bg-gray-700 text-gray-900 dark:text-white
                         focus:ring-2 focus:ring-blue-500 focus:border-transparent resize-none"
                rows={8}
              />
              <div className="flex items-center justify-between mt-3">
                <button
                  onClick={() => updateField('config', {...state.config, custom_headers: ''})}
                  className="px-3 py-1.5 text-xs text-gray-600 dark:text-gray-300 hover:text-gray-800 dark:hover:text-white"
                >
                  {isZh ? "清空" : "Clear"}
                </button>
                <div className="flex gap-2">
                  <button
                    onClick={() => setHeadersModalVisible(false)}
                    className="px-4 py-1.5 text-xs bg-gray-200 dark:bg-gray-600 text-gray-700 dark:text-gray-200 
                             hover:bg-gray-300 dark:hover:bg-gray-500 rounded transition-colors"
                  >
                    {isZh ? "取消" : "Cancel"}
                  </button>
                  <button
                    onClick={() => setHeadersModalVisible(false)}
                    className="px-4 py-1.5 text-xs bg-blue-600 hover:bg-blue-700 text-white rounded transition-colors"
                  >
                    {isZh ? "保存" : "Save"}
                  </button>
                </div>
              </div>
            </div>
          </div>
        </div>
      )}
      
      {/* 🔥 历史任务弹窗 */}
      {historyModalVisible && (
        <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-[1000] p-4">
          <div className="bg-white dark:bg-gray-800 rounded-lg shadow-xl w-full max-w-[700px] max-h-[80vh] overflow-hidden">
            <div className="flex items-center justify-between px-4 py-3 border-b border-gray-200 dark:border-gray-700">
              <h3 className="text-sm font-semibold text-gray-800 dark:text-white">
                📂 {isZh ? "历史任务" : "History Tasks"}
              </h3>
              <button
                onClick={() => setHistoryModalVisible(false)}
                className="text-gray-500 hover:text-gray-700 dark:text-gray-400 dark:hover:text-gray-200"
              >
                ✕
              </button>
            </div>
            <div className="px-4 pt-3 flex items-center justify-between gap-3 border-b border-gray-100 dark:border-gray-700/60 pb-3">
              <label className="flex items-center gap-2 text-xs text-gray-600 dark:text-gray-300">
                <input
                  type="checkbox"
                  checked={includeHiddenTasks}
                  onChange={(event) => {
                    const nextIncludeHidden = event.target.checked;
                    setIncludeHiddenTasks(nextIncludeHidden);
                    setSelectedTaskIds([]);
                    fetchHistoryTasks(nextIncludeHidden);
                  }}
                  className="w-4 h-4"
                />
                {isZh ? "显示水洞模块子任务" : "Show site pentest child tasks"}
              </label>
              <button
                onClick={() => fetchHistoryTasks()}
                className="px-3 py-1 text-xs bg-gray-100 hover:bg-gray-200 dark:bg-gray-700 dark:hover:bg-gray-600 text-gray-700 dark:text-gray-200 rounded"
              >
                {isZh ? "刷新" : "Refresh"}
              </button>
            </div>
            <div className="p-4">
              {loadingHistory ? (
                <div className="flex items-center justify-center py-8">
                  <span className="text-gray-500 dark:text-gray-400">加载中...</span>
                </div>
              ) : historyTasks.length === 0 ? (
                <div className="flex items-center justify-center py-8">
                  <span className="text-gray-500 dark:text-gray-400">{isZh ? "暂无历史任务" : "No history tasks"}</span>
                </div>
              ) : (
                <>
                  <div className="max-h-[400px] overflow-auto">
                    <table className="w-full text-sm">
                      <thead className="bg-gray-50 dark:bg-gray-700 sticky top-0">
                        <tr>
                          <th className="px-3 py-2 text-left">
                            <input
                              type="checkbox"
                              checked={selectedTaskIds.length === historyTasks.length && historyTasks.length > 0}
                              onChange={(e) => {
                                if (e.target.checked) {
                                  setSelectedTaskIds(historyTasks.map((t: any) => t.id));
                                } else {
                                  setSelectedTaskIds([]);
                                }
                              }}
                              className="w-4 h-4"
                            />
                          </th>
                          <th className="px-3 py-2 text-left text-xs font-medium text-gray-700 dark:text-gray-300">ID</th>
                          <th className="px-3 py-2 text-left text-xs font-medium text-gray-700 dark:text-gray-300">{isZh ? "任务名称" : "Task Name"}</th>
                          <th className="px-3 py-2 text-left text-xs font-medium text-gray-700 dark:text-gray-300">{isZh ? "目标" : "Target"}</th>
                          <th className="px-3 py-2 text-left text-xs font-medium text-gray-700 dark:text-gray-300">{isZh ? "状态" : "Status"}</th>
                          <th className="px-3 py-2 text-left text-xs font-medium text-gray-700 dark:text-gray-300">{isZh ? "结果数" : "Results"}</th>
                          <th className="px-3 py-2 text-left text-xs font-medium text-gray-700 dark:text-gray-300">{isZh ? "创建时间" : "Created"}</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-gray-200 dark:divide-gray-700">
                        {historyTasks.map((task: any) => (
                          <tr key={task.id} className="hover:bg-gray-50 dark:hover:bg-gray-700">
                            <td className="px-3 py-2">
                              <input
                                type="checkbox"
                                checked={selectedTaskIds.includes(task.id)}
                                onChange={(e) => {
                                  if (e.target.checked) {
                                    setSelectedTaskIds([...selectedTaskIds, task.id]);
                                  } else {
                                    setSelectedTaskIds(selectedTaskIds.filter(id => id !== task.id));
                                  }
                                }}
                                className="w-4 h-4"
                              />
                            </td>
                            <td className="px-3 py-2 text-xs text-gray-600 dark:text-gray-400">{task.id}</td>
                            <td className="px-3 py-2 text-xs text-gray-900 dark:text-white truncate max-w-[150px]" title={task.task_name}>
                              <div className="flex items-center gap-1 min-w-0">
                                <span className="truncate">{task.task_name || '-'}</span>
                                {task.task_source === 'site_breakthrough' ? (
                                  <span className="shrink-0 px-1.5 py-0.5 rounded bg-cyan-100 text-cyan-700 dark:bg-cyan-900/60 dark:text-cyan-200">
                                    水洞模块
                                  </span>
                                ) : null}
                              </div>
                            </td>
                            <td className="px-3 py-2 text-xs text-gray-600 dark:text-gray-400 truncate max-w-[150px]" title={task.target_url}>
                              {task.target_url || '-'}
                            </td>
                            <td className="px-3 py-2">
                              <span className={`px-2 py-0.5 text-xs rounded ${
                                task.status === 'completed' ? 'bg-green-100 dark:bg-green-900 text-green-800 dark:text-green-200' :
                                (task.status === 'running' || task.status === 'pending' || task.status === 'stopping') ? 'bg-blue-100 dark:bg-blue-900 text-blue-800 dark:text-blue-200' :
                                'bg-gray-100 dark:bg-gray-700 text-gray-800 dark:text-gray-200'
                              }`}>
                                {task.status === 'completed' ? '✅' : (task.status === 'running' || task.status === 'pending' || task.status === 'stopping') ? '🔄' : task.status === 'failed' ? '❌' : '⏸️'} {task.status}
                              </span>
                            </td>
                            <td className="px-3 py-2 text-xs text-gray-600 dark:text-gray-400">
                              {task.verified_paths || 0}
                            </td>
                            <td className="px-3 py-2 text-xs text-gray-600 dark:text-gray-400">
                              {task.created_at ? new Date(task.created_at).toLocaleString('zh-CN', { 
                                month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' 
                              }) : '-'}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                  
                  {/* 操作按钮 */}
                  <div className="flex items-center justify-between mt-4 pt-4 border-t border-gray-200 dark:border-gray-700">
                    <div className="text-xs text-gray-500 dark:text-gray-400">
                      {isZh ? `已选择 ${selectedTaskIds.length} 个任务` : `${selectedTaskIds.length} tasks selected`}
                    </div>
                    <div className="flex gap-2">
                      <button
                        onClick={deleteSelectedTasks}
                        disabled={selectedTaskIds.length === 0}
                        className="px-4 py-1.5 text-xs bg-red-600 hover:bg-red-700 text-white rounded transition-colors
                                 disabled:bg-gray-600 disabled:cursor-not-allowed"
                      >
                        🗑️ {isZh ? "删除选中" : "Delete"}
                      </button>
                      <button
                        onClick={loadSelectedTaskResults}
                        disabled={selectedTaskIds.length === 0}
                        className="px-4 py-1.5 text-xs bg-blue-600 hover:bg-blue-700 text-white rounded transition-colors
                                 disabled:bg-gray-600 disabled:cursor-not-allowed"
                      >
                        📥 {isZh ? "加载结果" : "Load Results"}
                      </button>
                    </div>
                  </div>
                </>
              )}
            </div>
          </div>
        </div>
      )}
      
      {/* 🔥 站点路由/端点弹窗 */}
      {routesModalVisible && (
        <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-[1000] p-4">
          <div className="bg-white dark:bg-gray-800 rounded-lg shadow-xl w-full max-w-[800px] max-h-[85vh] overflow-hidden">
            <div className="flex items-center justify-between px-4 py-3 border-b border-gray-200 dark:border-gray-700">
              <h3 className="text-sm font-semibold text-gray-800 dark:text-white">
                🛤️ {isZh ? "站点路由/端点" : "Site Routes/Endpoints"} 
                <span className="ml-2 text-xs font-normal text-gray-500">
                  ({discoveredRoutes.length} {isZh ? "条" : "items"})
                </span>
              </h3>
              <button
                onClick={() => setRoutesModalVisible(false)}
                className="text-gray-500 hover:text-gray-700 dark:text-gray-400 dark:hover:text-gray-200"
              >
                ✕
              </button>
            </div>
            <div className="p-4">
              {/* 搜索和操作栏 */}
              <div className="flex items-center gap-3 mb-3">
                <input
                  type="text"
                  value={routesFilter}
                  onChange={(e) => setRoutesFilter(e.target.value)}
                  placeholder={isZh ? "搜索路由..." : "Search routes..."}
                  className="flex-1 px-3 py-1.5 text-sm border border-gray-300 dark:border-gray-600 rounded-lg
                           bg-white dark:bg-gray-700 text-gray-900 dark:text-white"
                />
                <button
                  onClick={() => copyRoutesToClipboard(true)}
                  className="px-3 py-1.5 text-xs bg-blue-600 hover:bg-blue-700 text-white rounded transition-colors"
                >
                  📋 {isZh ? "复制路径" : "Copy Paths"}
                </button>
                <button
                  onClick={() => generateAiFuzz(false)}
                  disabled={aiFuzzLoading || discoveredRoutes.length === 0}
                  className="px-3 py-1.5 text-xs bg-purple-600 hover:bg-purple-700 text-white rounded transition-colors
                           disabled:bg-gray-600 disabled:cursor-not-allowed"
                >
                  {aiFuzzLoading ? "🔄" : "🤖"} {isZh ? "AI Fuzz" : "AI Fuzz"} {aiFuzzResults.length > 0 && !aiFuzzLoading ? `(${aiFuzzResults.reduce((sum, r) => sum + r.generated_paths.length, 0)})` : ''}
                </button>
              </div>
              
              {loadingRoutes ? (
                <div className="flex items-center justify-center py-12">
                  <span className="text-gray-500 dark:text-gray-400">{isZh ? "加载中..." : "Loading..."}</span>
                </div>
              ) : discoveredRoutes.length === 0 ? (
                <div className="flex items-center justify-center py-12">
                  <span className="text-gray-500 dark:text-gray-400">
                    {isZh ? "暂无发现的路由（请先执行扫描）" : "No routes discovered (run a scan first)"}
                  </span>
                </div>
              ) : (
                <div className="max-h-[500px] overflow-auto border border-gray-200 dark:border-gray-700 rounded-lg">
                  <table className="w-full text-sm">
                    <thead className="bg-gray-50 dark:bg-gray-700 sticky top-0">
                      <tr>
                        <th className="px-3 py-2 text-left text-xs font-medium text-gray-700 dark:text-gray-300 w-16">#</th>
                        <th className="px-3 py-2 text-left text-xs font-medium text-gray-700 dark:text-gray-300">{isZh ? "路径" : "Path"}</th>
                        <th className="px-3 py-2 text-left text-xs font-medium text-gray-700 dark:text-gray-300 w-32">{isZh ? "来源" : "Source"}</th>
                        <th className="px-3 py-2 text-left text-xs font-medium text-gray-700 dark:text-gray-300 w-28">{isZh ? "证据" : "Evidence"}</th>
                        <th className="px-3 py-2 text-left text-xs font-medium text-gray-700 dark:text-gray-300">{isZh ? "来源文件" : "Source URL"}</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-gray-200 dark:divide-gray-700">
                      {(routesFilter
                        ? discoveredRoutes.filter(r =>
                            r.path.toLowerCase().includes(routesFilter.toLowerCase()) ||
                            r.source.toLowerCase().includes(routesFilter.toLowerCase()) ||
                            (r.source_url || "").toLowerCase().includes(routesFilter.toLowerCase()) ||
                            (r.evidence_type || "").toLowerCase().includes(routesFilter.toLowerCase())
                          )
                        : discoveredRoutes
                      ).map((route, index) => (
                        <tr key={index} className="hover:bg-gray-50 dark:hover:bg-gray-700">
                          <td className="px-3 py-1.5 text-xs text-gray-500 dark:text-gray-400">{index + 1}</td>
                          <td className="px-3 py-1.5 text-xs text-gray-900 dark:text-white font-mono break-all">
                            {route.path}
                          </td>
                          <td className="px-3 py-1.5">
                            <span className={`px-2 py-0.5 text-xs rounded ${
                              route.source === 'redirect_chain' || route.source === 'js_redirect' ? 'bg-red-100 dark:bg-red-900 text-red-800 dark:text-red-200' :
                              route.source === 'crawler' ? 'bg-blue-100 dark:bg-blue-900 text-blue-800 dark:text-blue-200' :
                              route.source === 'wayback' ? 'bg-green-100 dark:bg-green-900 text-green-800 dark:text-green-200' :
                              route.source === 'smart_dict' ? 'bg-purple-100 dark:bg-purple-900 text-purple-800 dark:text-purple-200' :
                              route.source === 'backup' ? 'bg-orange-100 dark:bg-orange-900 text-orange-800 dark:text-orange-200' :
                              route.source === 'sourcemap_route' ? 'bg-pink-100 dark:bg-pink-900 text-pink-800 dark:text-pink-200' :
                              route.source === 'js_route' || route.source === 'js_analyzer' ? 'bg-indigo-100 dark:bg-indigo-900 text-indigo-800 dark:text-indigo-200' :
                              route.source.startsWith('headless') ? 'bg-cyan-100 dark:bg-cyan-900 text-cyan-800 dark:text-cyan-200' :
                              'bg-gray-100 dark:bg-gray-700 text-gray-800 dark:text-gray-200'
                            }`}>
                              {route.source === 'redirect_chain' ? '重定向链' :
                               route.source === 'js_redirect' ? 'JS跳转' : route.source}
                            </span>
                          </td>
                          <td className="px-3 py-1.5 text-xs text-gray-600 dark:text-gray-300">
                            {route.evidence_type || "-"}
                          </td>
                          <td className="px-3 py-1.5 text-xs text-gray-500 dark:text-gray-400 font-mono break-all max-w-[360px]" title={route.source_url || route.context || ""}>
                            {route.source_url || route.context || "-"}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
              
              {/* 统计信息 */}
              {discoveredRoutes.length > 0 && (
                <div className="mt-3 flex items-center justify-between text-xs text-gray-500 dark:text-gray-400">
                  <div>
                    {routesFilter && (
                      <span>
                        {isZh ? "筛选结果: " : "Filtered: "}
                        {discoveredRoutes.filter(r => 
                          r.path.toLowerCase().includes(routesFilter.toLowerCase()) || 
                          r.source.toLowerCase().includes(routesFilter.toLowerCase()) ||
                          (r.source_url || "").toLowerCase().includes(routesFilter.toLowerCase()) ||
                          (r.evidence_type || "").toLowerCase().includes(routesFilter.toLowerCase())
                        ).length} / {discoveredRoutes.length}
                      </span>
                    )}
                  </div>
                  <div className="flex gap-3">
                    {Object.entries(
                      discoveredRoutes.reduce((acc, r) => {
                        acc[r.source] = (acc[r.source] || 0) + 1;
                        return acc;
                      }, {} as Record<string, number>)
                    ).map(([source, count]) => (
                      <span key={source}>{source}: {count}</span>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
      
      {/* 🔥 Base API 路径配置弹窗 */}
      {baseApiPathModalVisible && (
        <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-[1000] p-4">
          <div className="bg-white dark:bg-gray-800 rounded-lg shadow-xl w-full max-w-[500px] max-h-[80vh] overflow-hidden">
            <div className="flex items-center justify-between px-4 py-3 border-b border-gray-200 dark:border-gray-700">
              <h3 className="text-sm font-semibold text-gray-800 dark:text-white">
                🔗 {isZh ? "接口前缀配置" : "Base API Path Configuration"}
              </h3>
              <button
                onClick={() => setBaseApiPathModalVisible(false)}
                className="text-gray-500 hover:text-gray-700 dark:text-gray-400 dark:hover:text-gray-200"
              >
                ✕
              </button>
            </div>
            <div className="p-4">
              <p className="text-xs text-gray-500 dark:text-gray-400 mb-3">
                {isZh 
                  ? "配置 Base API 路径，该路径会被拼接在目标 URL 的基础地址后面。例如：输入 http://example.com/api/v1，配置 /api/v2，最终扫描目标为 http://example.com/api/v2" 
                  : "Configure Base API path that will be appended to the base URL. Example: Input http://example.com/api/v1, configure /api/v2, final target will be http://example.com/api/v2"}
              </p>
              <div className="mb-3">
                <label className="block text-xs text-gray-600 dark:text-gray-400 mb-1">
                  {isZh ? "接口前缀" : "Base API Path"}
                </label>
                <input
                  type="text"
                  value={state.config.base_api_path}
                  onChange={(e) => updateField('config', {...state.config, base_api_path: e.target.value})}
                  placeholder={isZh ? "例如: /api/v1 或 /api/v2" : "e.g. /api/v1 or /api/v2"}
                  className="w-full px-3 py-2 text-sm border border-gray-300 dark:border-gray-600 rounded-lg
                           bg-white dark:bg-gray-700 text-gray-900 dark:text-white
                           focus:ring-2 focus:ring-blue-500 focus:border-transparent font-mono"
                />
                <p className="text-xs text-gray-400 dark:text-gray-500 mt-1">
                  {isZh ? "提示：路径会自动添加前导 /，无需手动输入" : "Tip: Leading / will be added automatically"}
                </p>
              </div>
              {state.config.base_api_path && (
                <div className="mb-3 p-2 bg-blue-50 dark:bg-blue-900/20 rounded-lg border border-blue-200 dark:border-blue-700">
                  <p className="text-xs font-medium text-blue-700 dark:text-blue-300 mb-1">
                    {isZh ? "示例效果：" : "Example:"}
                  </p>
                  <p className="text-xs text-gray-600 dark:text-gray-400 font-mono">
                    {isZh ? "输入 URL：" : "Input URL: "}
                    <span className="text-gray-800 dark:text-gray-200">http://example.com/api/v1/users</span>
                  </p>
                  <p className="text-xs text-gray-600 dark:text-gray-400 font-mono">
                    {isZh ? "实际扫描：" : "Actual scan: "}
                    <span className="text-green-600 dark:text-green-400">
                      http://example.com{state.config.base_api_path.startsWith('/') ? state.config.base_api_path : `/${state.config.base_api_path}`}
                    </span>
                  </p>
                </div>
              )}
              <div className="flex items-center justify-between mt-4">
                <button
                  onClick={() => updateField('config', {...state.config, base_api_path: ''})}
                  className="px-3 py-1.5 text-xs text-gray-600 dark:text-gray-300 hover:text-gray-800 dark:hover:text-white"
                >
                  {isZh ? "清空" : "Clear"}
                </button>
                <div className="flex gap-2">
                  <button
                    onClick={() => setBaseApiPathModalVisible(false)}
                    className="px-4 py-1.5 text-xs bg-gray-200 dark:bg-gray-600 text-gray-700 dark:text-gray-200 
                             hover:bg-gray-300 dark:hover:bg-gray-500 rounded transition-colors"
                  >
                    {isZh ? "取消" : "Cancel"}
                  </button>
                  <button
                    onClick={() => setBaseApiPathModalVisible(false)}
                    className="px-4 py-1.5 text-xs bg-blue-600 hover:bg-blue-700 text-white rounded transition-colors"
                  >
                    {isZh ? "保存" : "Save"}
                  </button>
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* 🔥 重发包调试弹窗：左请求 raw / 右响应 raw，点击保存才入库 */}
      {replayModalVisible && (
        <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-[1000] p-4">
          <div className="bg-white dark:bg-gray-800 rounded-lg shadow-xl w-full max-w-[90vw] max-h-[85vh] overflow-hidden">
            <div className="flex items-center justify-between px-4 py-3 border-b border-gray-200 dark:border-gray-700">
              <div className="flex flex-col">
                <div className="flex items-center gap-2">
                  <h3 className="text-sm font-semibold text-gray-800 dark:text-white">
                    🧪 {isZh ? "重发包调试" : "Replay Debug"}
                  </h3>
                  <div className="flex items-center gap-1 text-xs">
                    <button
                      onClick={() => setReplayTab("single")}
                      className={`px-2 py-0.5 rounded ${
                        replayTab === "single"
                          ? "bg-blue-600 text-white"
                          : "bg-gray-200 dark:bg-gray-700 text-gray-700 dark:text-gray-200"
                      }`}
                    >
                      {isZh ? "单次" : "Single"}
                    </button>
                    <button
                      onClick={() => setReplayTab("fuzz")}
                      className={`px-2 py-0.5 rounded ${
                        replayTab === "fuzz"
                          ? "bg-purple-600 text-white"
                          : "bg-gray-200 dark:bg-gray-700 text-gray-700 dark:text-gray-200"
                      }`}
                      title={isZh ? "在模板请求中用 §payload§ 标记注入点" : "Use §payload§ in template"}
                    >
                      {isZh ? "Fuzz" : "Fuzz"}
                    </button>
                  </div>
                </div>
                <div className="text-xs text-gray-500 dark:text-gray-400 mt-0.5 font-mono">
                  {replayMeta.parsedUrl ? replayMeta.parsedUrl : replayDefaultUrl}
                </div>
              </div>
              <div className="flex items-center gap-2">
                {replayTab === "fuzz" && (
                  <button
                    onClick={runFuzz}
                    disabled={fuzzRunning || replayLoading || replaySaving}
                    className="px-3 py-1.5 text-xs bg-purple-600 hover:bg-purple-700 text-white rounded transition-colors disabled:bg-gray-600 disabled:cursor-not-allowed"
                    title={isZh ? "批量替换 §payload§ 并发送" : "Run fuzz"}
                  >
                    {fuzzRunning
                      ? `${fuzzProgress.current}/${fuzzProgress.total}`
                      : (isZh ? "运行Fuzz" : "Run Fuzz")}
                  </button>
                )}
                <button
                  onClick={() => sendReplay(false)}
                  disabled={replayLoading || replaySaving}
                  className="px-3 py-1.5 text-xs bg-blue-600 hover:bg-blue-700 text-white rounded transition-colors disabled:bg-gray-600 disabled:cursor-not-allowed"
                >
                  {replayLoading ? (isZh ? "发送中..." : "Sending...") : (isZh ? "发送" : "Send")}
                </button>
                <button
                  onClick={() => sendReplay(true)}
                  disabled={replayLoading || replaySaving}
                  className="px-3 py-1.5 text-xs bg-green-600 hover:bg-green-700 text-white rounded transition-colors disabled:bg-gray-600 disabled:cursor-not-allowed"
                  title={isZh ? "点击后保存到当前任务结果（历史任务可查）" : "Save to task results"}
                >
                  {replaySaving ? (isZh ? "保存中..." : "Saving...") : (isZh ? "保存到结果" : "Save")}
                </button>
                <button
                  onClick={() => setReplayModalVisible(false)}
                  className="text-gray-500 hover:text-gray-700 dark:text-gray-400 dark:hover:text-gray-200"
                >
                  ✕
                </button>
              </div>
            </div>

            {/* body */}
            <div className="p-4 grid grid-cols-2 gap-3" style={{ height: "70vh", maxHeight: "70vh" }}>
              <div className="flex flex-col overflow-hidden">
                <div className="flex items-center justify-between mb-1">
                  <div className="text-xs text-gray-600 dark:text-gray-300">
                    {replayTab === "fuzz" ? (isZh ? "请求(raw)（当前选中/可编辑）" : "Request (raw) (selected/editable)") : (isZh ? "请求(raw)" : "Request (raw)")}
                  </div>
                  <div className="flex items-center gap-1">
                    {/* 这些按钮全部保持"还原模板"同款样式，不新增布局高度 */}
                    <button
                      onClick={() => {
                        // 🔥 标记payload：选中文本后点击按钮自动在左右添加§
                        const textarea = replayReqTextareaRef.current;
                        if (!textarea) {
                          // 降级方案：直接在末尾插入§payload§
                          setReplayReqRaw(replayReqRaw + "§payload§");
                          return;
                        }
                        const start = textarea.selectionStart;
                        const end = textarea.selectionEnd;
                        if (start === end) {
                          // 没有选中文本，直接在光标位置插入§payload§
                          const before = replayReqRaw.slice(0, start);
                          const after = replayReqRaw.slice(start);
                          setReplayReqRaw(before + "§payload§" + after);
                          // 设置光标位置到§payload§之后
                          setTimeout(() => {
                            textarea.selectionStart = textarea.selectionEnd = start + 9; // "§payload§".length
                            textarea.focus();
                          }, 0);
                        } else {
                          // 选中了文本，在左右添加§
                          const before = replayReqRaw.slice(0, start);
                          const selected = replayReqRaw.slice(start, end);
                          const after = replayReqRaw.slice(end);
                          setReplayReqRaw(before + "§" + selected + "§" + after);
                          // 设置光标位置到标记后的文本之后
                          setTimeout(() => {
                            textarea.selectionStart = textarea.selectionEnd = start + selected.length + 2; // "§...§".length
                            textarea.focus();
                          }, 0);
                        }
                      }}
                      className="text-xs px-2 py-0.5 rounded bg-gray-200 dark:bg-gray-700 text-gray-700 dark:text-gray-200 hover:bg-gray-300 dark:hover:bg-gray-600"
                      title={isZh ? "标记payload：选中文本后点击自动在左右添加§" : "Mark payload: select text and click to add §"}
                    >
                      {isZh ? "标记payload" : "Mark"}
                    </button>
                    <button
                      onClick={cycleMethodSmart}
                      className="text-xs px-2 py-0.5 rounded bg-gray-200 dark:bg-gray-700 text-gray-700 dark:text-gray-200 hover:bg-gray-300 dark:hover:bg-gray-600"
                      title={isZh ? "切换请求方法（GET带参数→POST会自动把参数搬到Body）" : "Cycle method (GET query -> POST body)"}
                    >
                      {isZh ? "请求方法" : "Method"}
                    </button>
                    {hasBodyParams(replayReqRaw) && (
                      <>
                        <button
                          onClick={() => convertBodyTo("json")}
                          className="text-xs px-2 py-0.5 rounded bg-gray-200 dark:bg-gray-700 text-gray-700 dark:text-gray-200 hover:bg-gray-300 dark:hover:bg-gray-600"
                          title={isZh ? "转换为 JSON Body" : "Convert to JSON body"}
                        >
                          json
                        </button>
                        <button
                          onClick={() => convertBodyTo("urlform")}
                          className="text-xs px-2 py-0.5 rounded bg-gray-200 dark:bg-gray-700 text-gray-700 dark:text-gray-200 hover:bg-gray-300 dark:hover:bg-gray-600"
                          title={isZh ? "转换为 x-www-form-urlencoded" : "Convert to x-www-form-urlencoded"}
                        >
                          urlform
                        </button>
                        <button
                          onClick={() => convertBodyTo("multipart")}
                          className="text-xs px-2 py-0.5 rounded bg-gray-200 dark:bg-gray-700 text-gray-700 dark:text-gray-200 hover:bg-gray-300 dark:hover:bg-gray-600"
                          title={isZh ? "转换为 multipart/form-data" : "Convert to multipart/form-data"}
                        >
                          multipart
                        </button>
                      </>
                    )}
                    <button
                      onClick={() => {
                        setReplayReqRaw(fuzzTemplateRaw || replayReqRaw);
                        setReplayRespRaw("");
                        setReplayMeta({});
                      }}
                      className="text-xs px-2 py-0.5 rounded bg-gray-200 dark:bg-gray-700 text-gray-700 dark:text-gray-200 hover:bg-gray-300 dark:hover:bg-gray-600"
                      title={isZh ? "把左侧请求恢复为模板请求" : "Restore template request"}
                    >
                      {isZh ? "还原模板" : "Restore"}
                    </button>
                  </div>
                </div>

                <textarea
                  ref={replayReqTextareaRef}
                  value={replayReqRaw}
                  onChange={(e) => setReplayReqRaw(e.target.value)}
                  className="flex-1 w-full px-3 py-2 text-xs font-mono border border-gray-300 dark:border-gray-600 rounded-lg
                           bg-white dark:bg-gray-900 text-gray-900 dark:text-white resize-none overflow-auto"
                />
                {replayTab === "fuzz" && (
                  <div className="mt-2 text-xs">
                    <div className="text-gray-600 dark:text-gray-300 mb-1">
                      {isZh ? "Fuzz参数（在模板请求中用 §任意名称§ 标记注入点，如 §payload§、§id§）" : "Fuzz params (use §marker§ in template, e.g. §payload§ or §id§)"}
                    </div>
                    <div className="flex items-center gap-2 mb-2">
                      <label className="text-gray-500 dark:text-gray-400">{isZh ? "并发" : "Concurrency"}</label>
                      <input
                        type="number"
                        value={fuzzConcurrency}
                        onChange={(e) => setFuzzConcurrency(Math.max(1, Math.min(30, parseInt(e.target.value || "1", 10))))}
                        className="w-20 px-2 py-1 text-xs border border-gray-300 dark:border-gray-600 rounded
                                 bg-white dark:bg-gray-900 text-gray-900 dark:text-white"
                      />
                      <button
                        onClick={() => setShowFuzzHistory(v => !v)}
                        className="text-xs px-2 py-1 rounded bg-gray-200 dark:bg-gray-700 text-gray-700 dark:text-gray-200 hover:bg-gray-300 dark:hover:bg-gray-600"
                      >
                        {isZh ? `历史(${fuzzSessions.length})` : `History(${fuzzSessions.length})`}
                      </button>
                      <span className="ml-auto text-gray-500 dark:text-gray-400">
                        {isZh ? '提示：选中某条后可直接点「保存到结果」' : 'Tip: select one then click Save'}
                      </span>
                    </div>
                    {showFuzzHistory && fuzzSessions.length > 0 && (
                      <div className="mb-2 border border-gray-200 dark:border-gray-700 rounded-lg overflow-hidden">
                        <div className="flex items-center justify-between px-2 py-1 bg-gray-50 dark:bg-gray-700 text-xs font-medium">
                          <span>{isZh ? "Fuzz 历史记录" : "Fuzz History"}</span>
                          <button
                            onClick={() => { if (confirm(isZh ? "确认清空所有历史？" : "Clear all history?")) setFuzzSessions([]); }}
                            className="text-red-500 hover:text-red-700 text-xs"
                          >{isZh ? "清空" : "Clear"}</button>
                        </div>
                        <div className="max-h-[160px] overflow-auto divide-y divide-gray-200 dark:divide-gray-700">
                          {fuzzSessions.map(s => (
                            <div
                              key={s.id}
                              className="flex items-center gap-2 px-2 py-1.5 hover:bg-gray-50 dark:hover:bg-gray-800 cursor-pointer text-xs"
                              onClick={() => {
                                setReplayReqRaw(s.template);
                                setFuzzResults(s.results);
                                setFuzzSelectedIndex(-1);
                                setShowFuzzHistory(false);
                              }}
                            >
                              <span className="text-gray-400 shrink-0">{new Date(s.createdAt).toLocaleString()}</span>
                              <span className="text-gray-500 shrink-0">{s.payloadCount}p / {s.results.length}r</span>
                              <span className="truncate text-gray-700 dark:text-gray-300 font-mono">{s.template.split('\n')[0]}</span>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                    <textarea
                      value={fuzzPayloadsInput}
                      onChange={(e) => setFuzzPayloadsInput(e.target.value)}
                      placeholder={isZh ? "payload 每行一个\n例如:\nadmin\nlogin\nconfig\n1\n2\n3" : "payloads, one per line"}
                      className="w-full px-3 py-2 text-xs font-mono border border-gray-300 dark:border-gray-600 rounded-lg
                               bg-white dark:bg-gray-900 text-gray-900 dark:text-white resize-none overflow-auto"
                      rows={6}
                    />
                    {fuzzResults.length > 0 && (
                      <div className="mt-2 max-h-[180px] overflow-auto border border-gray-200 dark:border-gray-700 rounded-lg">
                        <table className="w-full text-xs">
                          <thead className="bg-gray-50 dark:bg-gray-700 sticky top-0">
                            <tr>
                              <th className="px-2 py-1 text-left" colSpan={4}>
                                {fuzzRunning
                                  ? <span className="text-purple-500">{fuzzProgress.current}/{fuzzProgress.total}</span>
                                  : <span className="text-gray-500">{fuzzResults.length}/{fuzzProgress.total || fuzzResults.length}</span>
                                }
                              </th>
                            </tr>
                            <tr>
                              <th className="px-2 py-1 text-left">{isZh ? "payload" : "payload"}</th>
                              <th className="px-2 py-1 text-left">{isZh ? "状态" : "status"}</th>
                              <th className="px-2 py-1 text-left">{isZh ? "耗时(ms)" : "ms"}</th>
                              <th className="px-2 py-1 text-left">{isZh ? "长度" : "length"}</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-gray-200 dark:divide-gray-700">
                            {fuzzResults.map((it, idx) => {
                              // 🔥 计算响应长度（从response_raw中提取）
                              let responseLength = 0;
                              if (it.response_raw) {
                                // 响应格式：HTTP/1.1 200 OK\r\nHeaders...\r\n\r\nBody
                                const bodyStart = it.response_raw.indexOf("\n\n");
                                if (bodyStart >= 0) {
                                  responseLength = it.response_raw.slice(bodyStart + 2).length;
                                } else {
                                  const bodyStart2 = it.response_raw.indexOf("\r\n\r\n");
                                  if (bodyStart2 >= 0) {
                                    responseLength = it.response_raw.slice(bodyStart2 + 4).length;
                                  }
                                }
                              }
                              
                              return (
                                <tr
                                  key={idx}
                                  className={`cursor-pointer hover:bg-gray-100 dark:hover:bg-gray-700 ${
                                    idx === fuzzSelectedIndex ? "bg-blue-50 dark:bg-blue-900/20" : ""
                                  }`}
                                  onClick={() => {
                                    setFuzzSelectedIndex(idx);
                                    if (it.request_raw) setReplayReqRaw(it.request_raw);
                                    if (it.response_raw) setReplayRespRaw(it.response_raw);
                                    setReplayMeta({
                                      status: it.status_code,
                                      duration: it.duration_ms,
                                      truncated: it.truncated,
                                      parsedUrl: it.parsed_url,
                                      error: it.error,
                                    });
                                  }}
                                >
                                  <td className="px-2 py-1 font-mono text-gray-900 dark:text-white">{it.payload || "-"}</td>
                                  <td className="px-2 py-1 text-gray-700 dark:text-gray-200">
                                    {it.error ? "ERR" : (typeof it.status_code === "number" ? it.status_code : "-")}
                                  </td>
                                  <td className="px-2 py-1 text-gray-700 dark:text-gray-200">
                                    {typeof it.duration_ms === "number" ? it.duration_ms : "-"}
                                  </td>
                                  <td className="px-2 py-1 font-mono text-gray-600 dark:text-gray-300">
                                    {it.error ? "-" : (responseLength > 0 ? responseLength : "-")}
                                  </td>
                                </tr>
                              );
                            })}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </div>
                )}
              </div>
              <div className="flex flex-col overflow-hidden">
                <div className="flex items-center justify-between mb-1">
                  <div className="text-xs text-gray-600 dark:text-gray-300">{isZh ? "响应(raw)" : "Response (raw)"}</div>
                  <div className="flex items-center gap-2">
                    {replayMeta.error && (
                      <span className="text-xs text-red-600 dark:text-red-400">{replayMeta.error}</span>
                    )}
                    {typeof replayMeta.duration === "number" && (
                      <span className="text-xs px-2 py-0.5 rounded bg-gray-200 dark:bg-gray-700 text-gray-700 dark:text-gray-200 font-mono">
                        {replayMeta.duration}ms
                      </span>
                    )}
                  </div>
                </div>
                <textarea
                  value={replayRespRaw}
                  readOnly
                  className="flex-1 w-full px-3 py-2 text-xs font-mono border border-gray-300 dark:border-gray-600 rounded-lg
                           bg-gray-50 dark:bg-gray-900 text-gray-900 dark:text-white resize-none overflow-auto"
                />
              </div>
            </div>
          </div>
        </div>
      )}
      
      {/* 🔥 AI Fuzz 结果弹窗 */}
      {aiFuzzModalVisible && (
        <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-[1000] p-4">
          <div className="bg-white dark:bg-gray-800 rounded-lg shadow-xl w-full max-w-[900px] max-h-[85vh] overflow-hidden">
            <div className="flex items-center justify-between px-4 py-3 border-b border-gray-200 dark:border-gray-700">
              <h3 className="text-sm font-semibold text-gray-800 dark:text-white">
                🤖 AI Fuzz {isZh ? "生成结果" : "Generated Paths"}
                <span className="ml-2 text-xs font-normal text-gray-500">
                  ({aiFuzzResults.reduce((sum, r) => sum + r.generated_paths.length, 0)} {isZh ? "条路径" : "paths"})
                </span>
              </h3>
              <button
                onClick={() => setAiFuzzModalVisible(false)}
                className="text-gray-500 hover:text-gray-700 dark:text-gray-400 dark:hover:text-gray-200"
              >
                ✕
              </button>
            </div>
            <div className="p-4">
              {/* 操作按钮 */}
              <div className="flex items-center gap-3 mb-3">
                <button
                  onClick={copyFuzzPaths}
                  className="px-3 py-1.5 text-xs bg-blue-600 hover:bg-blue-700 text-white rounded transition-colors"
                >
                  📋 {isZh ? "复制所有路径" : "Copy All Paths"}
                </button>
                <button
                  onClick={addFuzzToDict}
                  className="px-3 py-1.5 text-xs bg-green-600 hover:bg-green-700 text-white rounded transition-colors"
                >
                  ➕ {isZh ? "添加到自定义字典" : "Add to Custom Dict"}
                </button>
                <button
                  onClick={() => generateAiFuzz(true)}
                  disabled={aiFuzzLoading || discoveredRoutes.length === 0}
                  className="px-3 py-1.5 text-xs bg-purple-600 hover:bg-purple-700 text-white rounded transition-colors
                           disabled:bg-gray-600 disabled:cursor-not-allowed"
                >
                  {aiFuzzLoading ? "🔄 " : "🔄 "}{isZh ? "重新生成" : "Regenerate"}
                </button>
                <span className="text-xs text-gray-500 dark:text-gray-400 ml-auto">
                  {isZh ? "基于" : "Based on"} {aiFuzzResults.length} {isZh ? "个路由生成" : "routes"}
                </span>
              </div>
              
              {/* 结果列表 */}
              <div className="max-h-[500px] overflow-auto border border-gray-200 dark:border-gray-700 rounded-lg">
                {aiFuzzResults.length === 0 ? (
                  <div className="flex items-center justify-center py-12">
                    <span className="text-gray-500 dark:text-gray-400">
                      {isZh ? "暂无生成结果" : "No results generated"}
                    </span>
                  </div>
                ) : (
                  <div className="divide-y divide-gray-200 dark:divide-gray-700">
                    {aiFuzzResults.map((result, index) => (
                      <div key={index} className="p-3">
                        <div className="flex items-center gap-2 mb-2">
                          <span className="text-xs font-medium text-blue-600 dark:text-blue-400 font-mono">
                            {result.base_path}
                          </span>
                          <span className="text-xs text-gray-500 dark:text-gray-400">
                            → {result.generated_paths.length} {isZh ? "条" : "paths"}
                          </span>
                          {result.reason && (
                            <span className="text-xs text-gray-400 dark:text-gray-500 ml-auto">
                              {result.reason}
                            </span>
                          )}
                        </div>
                        <div className="flex flex-wrap gap-1">
                          {result.generated_paths.slice(0, 20).map((path, pathIndex) => (
                            <span
                              key={pathIndex}
                              className="px-2 py-0.5 text-xs bg-gray-100 dark:bg-gray-700 text-gray-700 dark:text-gray-300 rounded font-mono"
                              title={path}
                            >
                              {path.length > 40 ? path.slice(0, 40) + '...' : path}
                            </span>
                          ))}
                          {result.generated_paths.length > 20 && (
                            <span className="px-2 py-0.5 text-xs text-gray-500">
                              +{result.generated_paths.length - 20} {isZh ? "更多" : "more"}
                            </span>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* 🔥 敏感信息弹窗 */}
      {sensitiveInfoVisible && (
        <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-[1000] p-4">
          <div className="bg-white dark:bg-gray-800 rounded-lg shadow-xl w-full max-w-4xl max-h-[85vh] flex flex-col">
            <div className="flex items-center justify-between p-4 border-b border-gray-200 dark:border-gray-700">
              <div className="flex items-center gap-3">
                <h3 className="text-lg font-semibold text-gray-900 dark:text-white">
                  🔑 {isZh ? "敏感信息发现" : "Sensitive Info"}
                </h3>
                {sensitiveRiskStats && (
                  <div className="flex gap-1">
                    {(sensitiveRiskStats.critical || 0) > 0 && <span className="px-1.5 py-0.5 text-xs bg-red-100 text-red-700 dark:bg-red-900/30 dark:text-red-400 rounded">Critical: {sensitiveRiskStats.critical}</span>}
                    {(sensitiveRiskStats.high || 0) > 0 && <span className="px-1.5 py-0.5 text-xs bg-orange-100 text-orange-700 dark:bg-orange-900/30 dark:text-orange-400 rounded">High: {sensitiveRiskStats.high}</span>}
                    {(sensitiveRiskStats.medium || 0) > 0 && <span className="px-1.5 py-0.5 text-xs bg-yellow-100 text-yellow-700 dark:bg-yellow-900/30 dark:text-yellow-400 rounded">Medium: {sensitiveRiskStats.medium}</span>}
                    {(sensitiveRiskStats.low || 0) > 0 && <span className="px-1.5 py-0.5 text-xs bg-gray-100 text-gray-600 dark:bg-gray-700 dark:text-gray-400 rounded">Low: {sensitiveRiskStats.low}</span>}
                  </div>
                )}
              </div>
              <button onClick={() => setSensitiveInfoVisible(false)} className="text-gray-400 hover:text-gray-600 dark:hover:text-gray-300 text-xl">✕</button>
            </div>
            {/* 类别过滤 */}
            <div className="flex items-center gap-1 p-3 border-b border-gray-200 dark:border-gray-700 flex-wrap">
              {["all", "cloud_key", "token", "personal", "database", "endpoint", "credential", "cloud_storage", "webhook"].map(cat => (
                <button key={cat} onClick={() => { setSensitiveInfoCategory(cat); setTimeout(() => fetchSensitiveInfo(), 50); }}
                  className={`px-2 py-1 text-xs rounded ${sensitiveInfoCategory === cat ? "bg-blue-600 text-white" : "bg-gray-200 dark:bg-gray-700 text-gray-700 dark:text-gray-300 hover:bg-gray-300 dark:hover:bg-gray-600"}`}>
                  {cat === "all" ? (isZh ? "全部" : "All") : cat.replace(/_/g, " ")}
                </button>
              ))}
            </div>
            {/* 结果列表 */}
            <div className="flex-1 overflow-auto p-3">
              {sensitiveInfoLoading ? (
                <div className="text-center py-8 text-gray-400">{isZh ? "加载中..." : "Loading..."}</div>
              ) : sensitiveInfoResults.length === 0 ? (
                <div className="text-center py-8 text-gray-400">{isZh ? "暂无敏感信息" : "No sensitive info found"}</div>
              ) : (
                <table className="w-full text-xs">
                  <thead><tr className="text-left text-gray-500 dark:text-gray-400 border-b dark:border-gray-700">
                    <th className="py-2 px-2">{isZh ? "类型" : "Type"}</th>
                    <th className="py-2 px-2">{isZh ? "类别" : "Category"}</th>
                    <th className="py-2 px-2">{isZh ? "风险" : "Risk"}</th>
                    <th className="py-2 px-2">{isZh ? "值" : "Value"}</th>
                    <th className="py-2 px-2">{isZh ? "来源" : "Source"}</th>
                  </tr></thead>
                  <tbody>
                    {sensitiveInfoResults.map((item) => (
                      <tr key={item.id} className="border-b dark:border-gray-700/50 hover:bg-gray-50 dark:hover:bg-gray-700/30">
                        <td className="py-1.5 px-2 font-mono text-blue-600 dark:text-blue-400">{item.info_type}</td>
                        <td className="py-1.5 px-2"><span className="px-1.5 py-0.5 bg-gray-100 dark:bg-gray-700 rounded">{item.category}</span></td>
                        <td className="py-1.5 px-2">
                          <span className={`px-1.5 py-0.5 rounded text-xs ${
                            item.risk_level === "critical" ? "bg-red-100 text-red-700 dark:bg-red-900/30 dark:text-red-400" :
                            item.risk_level === "high" ? "bg-orange-100 text-orange-700 dark:bg-orange-900/30 dark:text-orange-400" :
                            item.risk_level === "medium" ? "bg-yellow-100 text-yellow-700 dark:bg-yellow-900/30 dark:text-yellow-400" :
                            "bg-gray-100 text-gray-600 dark:bg-gray-700 dark:text-gray-400"
                          }`}>{item.risk_level}</span>
                        </td>
                        <td className="py-1.5 px-2 font-mono text-xs max-w-[300px] truncate" title={item.info_value}>
                          {item.info_value.length > 40 ? item.info_value.slice(0, 4) + "****" + item.info_value.slice(-4) : item.info_value}
                        </td>
                        <td className="py-1.5 px-2 text-gray-500 dark:text-gray-400 max-w-[150px] truncate" title={item.source_url}>{item.file_name}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          </div>
        </div>
      )}
        </>,
        document.body
      )}
    </>
  );
}
