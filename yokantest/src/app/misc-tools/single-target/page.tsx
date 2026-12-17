"use client";

import React, { useEffect, useMemo, useState } from "react";
import { App, Progress, Tag } from "antd";
import { usePersistentStateEx } from "@/hooks/usePersistentState";
import { MiscResultsWorkspace } from "@/components/layout/MiscResultsWorkspace";
import apiService from "../../api/apiService";
import { persistentGet, persistentSet } from "@/utils/persistentCache";

interface Finding {
  id: string;
  module: string;
  title: string;
  severity: "critical" | "high" | "medium" | "low" | "info" | string;
  target: string;
  evidence: string;
  advice: string;
}

interface Probe {
  url: string;
  method: string;
  status_code: number;
  length: number;
  duration_ms: number;
  risk: string;
  note: string;
}

interface BreakthroughResult {
  target: string;
  base_url: string;
  host: string;
  ip_addresses: string[];
  open_ports: number[];
  fingerprints: Array<Record<string, any>>;
  routes: string[];
  fuzz_paths: string[];
  probes: Probe[];
  findings: Finding[];
  summary: Record<string, number>;
  headers: Record<string, string>;
  file_leak_task_id?: number;
  file_leak_config?: Record<string, any>;
  elapsed_ms: number;
}

type ConfigPanel =
  | "targets"
  | "headers"
  | "checks"
  | "ai"
  | "proxy"
  | "fileLeak"
  | "routes"
  | null;

const CHECK_GROUPS = [
  {
    title: "文件泄漏能力",
    items: ["浏览器渲染", "历史快照", "页面爬取", "智能字典", "备份文件"],
  },
  {
    title: "基础探测",
    items: [
      "接口发现",
      "点击劫持",
      "双击劫持",
      "CORS",
      "JSONP",
      "postMessage",
      "信息泄漏",
    ],
  },
  {
    title: "漏洞验证",
    items: [
      "越权检测",
      "SQL注入",
      "XSS",
      "任意文件读取",
      "SSRF",
      "开放重定向",
      "文件上传",
    ],
  },
  {
    title: "继承能力",
    items: ["域名解析", "指纹识别", "端口扫描", "漏洞扫描", "弱口令检测"],
  },
];

const CHECKS = CHECK_GROUPS.flatMap((group) => group.items);

const LEGACY_INTERFACE_CHECKS = new Set([
  "JS爬取",
  "API未授权",
  "AI路径Fuzz",
  "接口探测",
]);

const normalizeChecks = (values: string[]) => {
  const next = new Set(values.filter((item) => CHECKS.includes(item)));
  if (values.some((item) => LEGACY_INTERFACE_CHECKS.has(item)))
    next.add("接口发现");
  return Array.from(next);
};

const INHERITED_CHECKS = new Set([
  "域名解析",
  "指纹识别",
  "端口扫描",
  "弱口令检测",
]);

const FILE_LEAK_CHECKS = new Set([
  "浏览器渲染",
  "历史快照",
  "页面爬取",
  "智能字典",
  "备份文件",
]);

const AI_MODEL_OPTIONS = [
  { label: "GPT-4.1", value: "gpt-4.1" },
  { label: "GPT-4.1 mini", value: "gpt-4.1-mini" },
  { label: "DeepSeek Chat", value: "deepseek-chat" },
  { label: "DeepSeek Reasoner", value: "deepseek-reasoner" },
  { label: "GLM-4", value: "glm-4" },
  { label: "GLM-4 Flash", value: "glm-4-flash" },
  { label: "自定义", value: "__custom__" },
];

const severityLabel: Record<string, string> = {
  critical: "严重",
  high: "高危",
  medium: "中危",
  low: "低危",
  info: "信息",
};

const DOCX_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";

const xmlEscape = (value: unknown) =>
  String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");

const safeFilePart = (value: string) =>
  value
    .replace(/[^a-zA-Z0-9\u4e00-\u9fa5._-]+/g, "-")
    .replace(/^-+|-+$/g, "") || "target";

const paragraph = (text: unknown, style?: string) => {
  const styleXml = style ? `<w:pPr><w:pStyle w:val="${style}"/></w:pPr>` : "";
  const lines = String(text ?? "").split(/\r?\n/);
  const runXml = lines
    .map(
      (line, index) =>
        `${index > 0 ? "<w:br/>" : ""}<w:t xml:space="preserve">${xmlEscape(line)}</w:t>`,
    )
    .join("");
  return `<w:p>${styleXml}<w:r>${runXml}</w:r></w:p>`;
};

const tableCell = (text: unknown, width = 2400) => `
  <w:tc>
    <w:tcPr><w:tcW w:w="${width}" w:type="dxa"/></w:tcPr>
    ${paragraph(text)}
  </w:tc>`;

const tableRow = (cells: Array<unknown>, widths?: number[]) =>
  `<w:tr>${cells.map((cell, index) => tableCell(cell, widths?.[index] || 2400)).join("")}</w:tr>`;

const table = (rows: Array<Array<unknown>>, widths?: number[]) => `
  <w:tbl>
    <w:tblPr>
      <w:tblStyle w:val="TableGrid"/>
      <w:tblW w:w="0" w:type="auto"/>
      <w:tblBorders>
        <w:top w:val="single" w:sz="4" w:space="0" w:color="D9E2EC"/>
        <w:left w:val="single" w:sz="4" w:space="0" w:color="D9E2EC"/>
        <w:bottom w:val="single" w:sz="4" w:space="0" w:color="D9E2EC"/>
        <w:right w:val="single" w:sz="4" w:space="0" w:color="D9E2EC"/>
        <w:insideH w:val="single" w:sz="4" w:space="0" w:color="D9E2EC"/>
        <w:insideV w:val="single" w:sz="4" w:space="0" w:color="D9E2EC"/>
      </w:tblBorders>
    </w:tblPr>
    ${rows.map((row) => tableRow(row, widths)).join("")}
  </w:tbl>`;

const severityRank: Record<string, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

const buildReportDocumentXml = (result: BreakthroughResult) => {
  const sortedFindings = [...(result.findings || [])].sort(
    (a, b) => (severityRank[a.severity] ?? 9) - (severityRank[b.severity] ?? 9),
  );
  const generatedAt = new Date().toLocaleString("zh-CN", { hour12: false });
  const summaryRows = [
    ["目标", result.target || "-"],
    ["基础 URL", result.base_url || "-"],
    ["主机", result.host || "-"],
    ["生成时间", generatedAt],
    ["扫描耗时", `${result.elapsed_ms || 0} ms`],
    ["风险总数", result.summary?.total ?? sortedFindings.length],
    [
      "严重/高危/中危/低危/信息",
      `${result.summary?.critical || 0} / ${result.summary?.high || 0} / ${result.summary?.medium || 0} / ${result.summary?.low || 0} / ${result.summary?.info || 0}`,
    ],
  ];
  const findingRows =
    sortedFindings.length > 0
      ? sortedFindings.flatMap((item, index) => [
          [`${index + 1}. 漏洞名称`, item.title || "-"],
          ["风险等级", severityLabel[item.severity] || item.severity || "-"],
          ["漏洞类型", item.module || "-"],
          ["漏洞位置", item.target || "-"],
          ["漏洞说明/证据", item.evidence || "-"],
          ["修复建议", item.advice || "-"],
          [" ", " "],
        ])
      : [
          ["漏洞名称", "未发现明确风险"],
          [
            "漏洞说明",
            "本次扫描未产生高置信漏洞发现，建议结合认证态与更完整的业务流量继续复核。",
          ],
          ["修复建议", "保持最小权限、输入校验、安全响应头和日志监控。"],
        ];
  const fingerprintRows = (result.fingerprints || [])
    .slice(0, 30)
    .map((item) => [
      item.name || "-",
      item.version || "-",
      item.category || "-",
      item.source_url || "-",
    ]);
  const probeRows = (result.probes || [])
    .slice(0, 80)
    .map((item) => [
      item.status_code,
      item.method,
      `${item.length}`,
      `${item.duration_ms}ms`,
      item.url,
    ]);

  return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="${DOCX_NS}">
  <w:body>
    ${paragraph("水洞模块测试报告", "Title")}
    ${paragraph("一、报告概览", "Heading1")}
    ${table(summaryRows, [2200, 7200])}
    ${paragraph("二、风险汇总", "Heading1")}
    ${table(
      [
        ["严重", "高危", "中危", "低危", "信息", "总计"],
        [
          result.summary?.critical || 0,
          result.summary?.high || 0,
          result.summary?.medium || 0,
          result.summary?.low || 0,
          result.summary?.info || 0,
          result.summary?.total ?? sortedFindings.length,
        ],
      ],
      [1200, 1200, 1200, 1200, 1200, 1200],
    )}
    ${paragraph("三、漏洞详情", "Heading1")}
    ${table(findingRows, [2200, 7200])}
    ${paragraph("四、资产与指纹", "Heading1")}
    ${table(
      [
        ["IP 地址", (result.ip_addresses || []).join("\n") || "-"],
        ["开放端口", (result.open_ports || []).join(", ") || "-"],
        ["提取接口数量", (result.routes || []).length],
        ["Fuzz 路径数量", (result.fuzz_paths || []).length],
      ],
      [2200, 7200],
    )}
    ${fingerprintRows.length ? table([["名称", "版本", "分类", "来源"], ...fingerprintRows], [1800, 1600, 1800, 4200]) : paragraph("未识别到明确指纹。")}
    ${paragraph("五、探测记录摘要", "Heading1")}
    ${probeRows.length ? table([["状态", "方法", "长度", "耗时", "URL"], ...probeRows], [900, 900, 1000, 1000, 5600]) : paragraph("暂无探测记录。")}
    ${paragraph("六、说明", "Heading1")}
    ${paragraph("本报告由 Yokan 水洞模块自动生成。漏洞结论基于响应差分、特征命中、回连线索或认证态重放结果；重要业务系统建议结合人工复核和完整业务凭据进行二次确认。")}
    <w:sectPr><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1440" w:right="1200" w:bottom="1440" w:left="1200" w:header="720" w:footer="720" w:gutter="0"/></w:sectPr>
  </w:body>
</w:document>`;
};

const crcTable = (() => {
  const tableValues = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    tableValues[i] = c >>> 0;
  }
  return tableValues;
})();

const crc32 = (data: Uint8Array) => {
  let crc = 0xffffffff;
  for (const byte of data) crc = crcTable[(crc ^ byte) & 0xff] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
};

const u16 = (value: number) => [value & 0xff, (value >>> 8) & 0xff];
const u32 = (value: number) => [
  value & 0xff,
  (value >>> 8) & 0xff,
  (value >>> 16) & 0xff,
  (value >>> 24) & 0xff,
];

const createZip = (files: Record<string, string>) => {
  const encoder = new TextEncoder();
  const chunks: Uint8Array[] = [];
  const central: Uint8Array[] = [];
  let offset = 0;

  Object.entries(files).forEach(([name, content]) => {
    const nameBytes = encoder.encode(name);
    const data = encoder.encode(content);
    const crc = crc32(data);
    const localHeader = new Uint8Array([
      ...u32(0x04034b50),
      ...u16(20),
      ...u16(0),
      ...u16(0),
      ...u16(0),
      ...u16(0),
      ...u32(crc),
      ...u32(data.length),
      ...u32(data.length),
      ...u16(nameBytes.length),
      ...u16(0),
    ]);
    chunks.push(localHeader, nameBytes, data);
    central.push(
      new Uint8Array([
        ...u32(0x02014b50),
        ...u16(20),
        ...u16(20),
        ...u16(0),
        ...u16(0),
        ...u16(0),
        ...u16(0),
        ...u32(crc),
        ...u32(data.length),
        ...u32(data.length),
        ...u16(nameBytes.length),
        ...u16(0),
        ...u16(0),
        ...u16(0),
        ...u16(0),
        ...u32(0),
        ...u32(offset),
      ]),
      nameBytes,
    );
    offset += localHeader.length + nameBytes.length + data.length;
  });

  const centralSize = central.reduce((sum, item) => sum + item.length, 0);
  const end = new Uint8Array([
    ...u32(0x06054b50),
    ...u16(0),
    ...u16(0),
    ...u16(Object.keys(files).length),
    ...u16(Object.keys(files).length),
    ...u32(centralSize),
    ...u32(offset),
    ...u16(0),
  ]);
  return new Blob([...chunks, ...central, end], {
    type: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  });
};

const createReportDocxBlob = (result: BreakthroughResult) =>
  createZip({
    "[Content_Types].xml": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/><Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/></Types>`,
    "_rels/.rels": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>`,
    "word/_rels/document.xml.rels": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>`,
    "word/styles.xml": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:styles xmlns:w="${DOCX_NS}"><w:style w:type="paragraph" w:styleId="Title"><w:name w:val="Title"/><w:rPr><w:b/><w:sz w:val="40"/></w:rPr></w:style><w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:pPr><w:spacing w:before="360" w:after="160"/></w:pPr><w:rPr><w:b/><w:sz w:val="28"/></w:rPr></w:style><w:style w:type="table" w:styleId="TableGrid"><w:name w:val="Table Grid"/><w:tblPr><w:tblBorders><w:top w:val="single" w:sz="4" w:color="D9E2EC"/><w:left w:val="single" w:sz="4" w:color="D9E2EC"/><w:bottom w:val="single" w:sz="4" w:color="D9E2EC"/><w:right w:val="single" w:sz="4" w:color="D9E2EC"/><w:insideH w:val="single" w:sz="4" w:color="D9E2EC"/><w:insideV w:val="single" w:sz="4" w:color="D9E2EC"/></w:tblBorders></w:tblPr></w:style></w:styles>`,
    "word/document.xml": buildReportDocumentXml(result),
  });

const truncateMiddle = (value: string, limit = 120) => {
  if (!value || value.length <= limit) return value || "-";
  const edge = Math.floor((limit - 3) / 2);
  return `${value.slice(0, edge)}...${value.slice(-edge)}`;
};

const isJSRoute = (value: string) =>
  /\.(m?js|jsx|ts|tsx)(\?|$)/i.test(value) ||
  /\/_next\/|\/assets\/.*\.js|\/static\/.*\.js/i.test(value);
const isAPIRoute = (value: string) =>
  /(^|\/)api(\/|$)|graphql|swagger|openapi|rest|ajax|rpc|v[0-9]+\//i.test(
    value,
  );

const buildProxyURL = (
  type: string,
  host: string,
  port: number,
  username: string,
  password: string,
) => {
  const normalizedHost = host.trim();
  if (!normalizedHost || !port) return "";
  const auth = username.trim()
    ? `${encodeURIComponent(username.trim())}${password ? `:${encodeURIComponent(password)}` : ""}@`
    : "";
  return `${type}://${auth}${normalizedHost}:${port}`;
};

const mergeSummaries = (items: BreakthroughResult[]) =>
  items.reduce<Record<string, number>>(
    (acc, item) => {
      Object.entries(item.summary || {}).forEach(([key, value]) => {
        acc[key] = (acc[key] || 0) + Number(value || 0);
      });
      return acc;
    },
    { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 },
  );

const uniqueStrings = (values: string[]) =>
  Array.from(new Set(values.filter(Boolean)));
const uniqueNumbers = (values: number[]) =>
  Array.from(new Set(values.filter((value) => Number.isFinite(value)))).sort(
    (a, b) => a - b,
  );

const parseLines = (input: string) =>
  input
    .split(/\r?\n/)
    .map((item) => item.trim())
    .filter(Boolean);

const parseCsvStrings = (input: string) =>
  input
    .split(/[,，\s]+/)
    .map((item) => item.trim())
    .filter(Boolean);

const parseCsvNumbers = (input: string) =>
  parseCsvStrings(input)
    .map((item) => Number.parseInt(item, 10))
    .filter((item) => Number.isFinite(item) && item > 0 && item < 1000);

const selectedFileLeakModes = (checks: string[], riskLevel: string) => {
  const selected = new Set(checks);
  const modes: string[] = [];
  if (selected.has("浏览器渲染")) modes.push("headless");
  if (selected.has("历史快照")) modes.push("wayback");
  if (selected.has("页面爬取") || selected.has("接口发现")) modes.push("crawler");
  if (selected.has("智能字典")) modes.push("smart_dict");
  if (selected.has("备份文件")) modes.push("backup");
  if (modes.length === 0) {
    modes.push("wayback", "crawler", "backup");
    if (riskLevel === "aggressive") modes.push("headless", "smart_dict");
  }
  return Array.from(new Set(modes));
};

const mergeBatchResults = (items: BreakthroughResult[]): BreakthroughResult => {
  if (items.length === 1) return items[0];
  return {
    target: items
      .map((item) => item.target || item.base_url)
      .filter(Boolean)
      .join("\n"),
    base_url: `${items.length} targets`,
    host: `batch-${items.length}`,
    ip_addresses: uniqueStrings(
      items.flatMap((item) => item.ip_addresses || []),
    ),
    open_ports: uniqueNumbers(items.flatMap((item) => item.open_ports || [])),
    fingerprints: items.flatMap((item) => item.fingerprints || []),
    routes: uniqueStrings(items.flatMap((item) => item.routes || [])),
    fuzz_paths: uniqueStrings(items.flatMap((item) => item.fuzz_paths || [])),
    probes: items.flatMap((item) => item.probes || []),
    findings: items.flatMap((item) => item.findings || []),
    summary: mergeSummaries(items),
    headers: {},
    file_leak_task_id: items.find((item) => item.file_leak_task_id)?.file_leak_task_id,
    file_leak_config: items.find((item) => item.file_leak_config)?.file_leak_config,
    elapsed_ms: items.reduce((sum, item) => sum + (item.elapsed_ms || 0), 0),
  };
};

const severityClass: Record<string, string> = {
  critical: "single-target-severity-critical",
  high: "single-target-severity-high",
  medium: "single-target-severity-medium",
  low: "single-target-severity-low",
  info: "single-target-severity-info",
};

export default function SingleTargetPage() {
  const { message } = App.useApp();
  const [target, setTarget] = usePersistentStateEx(
    "misc-single-target-input",
    "https://example.com",
  );
  const [headers, setHeaders] = usePersistentStateEx(
    "misc-single-target-headers",
    "",
  );
  const [secondaryHeaders, setSecondaryHeaders] = usePersistentStateEx(
    "misc-single-target-secondary-headers",
    "",
  );
  const [riskLevel, setRiskLevel] = usePersistentStateEx(
    "misc-single-target-risk-level",
    "standard",
  );
  const [maxRequests, setMaxRequests] = usePersistentStateEx(
    "misc-single-target-max-requests",
    260,
  );
  const [ssrfCanaryUrl, setSsrfCanaryUrl] = usePersistentStateEx(
    "misc-single-target-ssrf-canary",
    "",
  );
  const [aiBaseURL, setAiBaseURL] = usePersistentStateEx(
    "misc-single-target-ai-base-url",
    "",
  );
  const [aiApiKey, setAiApiKey] = usePersistentStateEx(
    "misc-single-target-ai-api-key",
    "",
  );
  const [aiModelPreset, setAiModelPreset] = usePersistentStateEx(
    "misc-single-target-ai-model-preset",
    "deepseek-chat",
  );
  const [aiModel, setAiModel] = usePersistentStateEx(
    "misc-single-target-ai-model",
    "deepseek-chat",
  );
  const [enableAI, setEnableAI] = usePersistentStateEx(
    "misc-single-target-enable-ai",
    true,
  );
  const [timeout, setTimeoutValue] = usePersistentStateEx(
    "misc-single-target-timeout",
    12,
  );
  const [concurrency, setConcurrency] = usePersistentStateEx(
    "misc-single-target-concurrency",
    10,
  );
  const [proxyEnabled, setProxyEnabled] = usePersistentStateEx(
    "misc-single-target-proxy-enabled",
    false,
  );
  const [proxyType, setProxyType] = usePersistentStateEx(
    "misc-single-target-proxy-type",
    "http",
  );
  const [proxyHost, setProxyHost] = usePersistentStateEx(
    "misc-single-target-proxy-host",
    "127.0.0.1",
  );
  const [proxyPort, setProxyPort] = usePersistentStateEx(
    "misc-single-target-proxy-port",
    7890,
  );
  const [proxyUsername, setProxyUsername] = usePersistentStateEx(
    "misc-single-target-proxy-username",
    "",
  );
  const [proxyPassword, setProxyPassword] = usePersistentStateEx(
    "misc-single-target-proxy-password",
    "",
  );
  const [fileLeakBaseApiPath, setFileLeakBaseApiPath] = usePersistentStateEx(
    "misc-single-target-file-leak-base-api-path",
    "",
  );
  const [fileLeakCustomDictInput, setFileLeakCustomDictInput] =
    usePersistentStateEx(
      "misc-single-target-file-leak-custom-dict",
      "",
    );
  const [fileLeakDictCategory, setFileLeakDictCategory] = usePersistentStateEx(
    "misc-single-target-file-leak-dict-category",
    "custom",
  );
  const [fileLeakExcludeExtensionsInput, setFileLeakExcludeExtensionsInput] =
    usePersistentStateEx(
      "misc-single-target-file-leak-exclude-extensions",
      ".jpg,.jpeg,.png,.css,.js",
    );
  const [fileLeakExcludeStatusCodesInput, setFileLeakExcludeStatusCodesInput] =
    usePersistentStateEx(
      "misc-single-target-file-leak-exclude-status-codes",
      "404,403,500,503,412,418",
    );
  const [testingProxy, setTestingProxy] = useState(false);
  const [selectedChecks, setSelectedChecks] = usePersistentStateEx<string[]>(
    "misc-single-target-checks",
    CHECKS,
  );
  const [loading, setLoading] = usePersistentStateEx(
    "misc-single-target-loading",
    false,
  );
  const [progress, setProgress] = usePersistentStateEx(
    "misc-single-target-progress",
    0,
  );
  const [currentTarget, setCurrentTarget] = usePersistentStateEx(
    "misc-single-target-current-target",
    "",
  );
  const [lastRunAt, setLastRunAt] = usePersistentStateEx(
    "misc-single-target-last-run-at",
    "",
  );
  const [taskId, setTaskId] = usePersistentStateEx(
    "misc-single-target-task-id",
    "",
  );
  const [activePanel, setActivePanel] = useState<ConfigPanel>(null);
  const [result, setResult] = useState<BreakthroughResult | null>(null);

  useEffect(() => {
    let cancelled = false;
    persistentGet<BreakthroughResult>("misc-tool-result-single-target-breakthrough")
      .then((cached) => {
        if (!cancelled && cached) setResult(cached);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, []);

  const findings = result?.findings || [];
  const activeChecks = useMemo(
    () => normalizeChecks(selectedChecks),
    [selectedChecks],
  );
  const routeRecords = useMemo(() => {
    const rows = [
      ...(result?.routes || []).map((value) => ({ type: "爬取", value })),
      ...(result?.fuzz_paths || []).map((value) => ({ type: "推测", value })),
    ];
    const seen = new Set<string>();
    return rows.filter((item) => {
      const key = `${item.type}:${item.value}`;
      if (!item.value || seen.has(key)) return false;
      seen.add(key);
      return true;
    });
  }, [result]);
  const routeInsights = useMemo(() => {
    const probeByRouteKey = new Map<string, Probe>();
    for (const probe of result?.probes || []) {
      if (!probe.url) continue;
      probeByRouteKey.set(probe.url, probe);
      try {
        const parsed = new URL(probe.url);
        probeByRouteKey.set(parsed.pathname, probe);
        probeByRouteKey.set(`${parsed.pathname}${parsed.search}`, probe);
      } catch {
        // path-only probe URL; keep exact key only
      }
    }
    const jsFiles = routeRecords.filter((route) => isJSRoute(route.value));
    const apiRoutes = routeRecords
      .filter(
        (route) =>
          route.type === "推测" ||
          isAPIRoute(route.value) ||
          probeByRouteKey.has(route.value),
      )
      .map((route) => ({ ...route, probe: probeByRouteKey.get(route.value) }));
    const sensitive = (result?.findings || [])
      .filter((item) =>
        /信息泄漏|敏感|文件泄漏|API未授权|secret|token|key/i.test(
          `${item.module} ${item.title} ${item.evidence}`,
        ),
      )
      .map((item) => ({
        path: item.target,
        title: item.title,
        evidence: item.evidence,
        module: item.module,
      }));
    return { jsFiles, apiRoutes, sensitive };
  }, [result, routeRecords]);
  const batchTargets = useMemo(
    () =>
      target
        .split(/[\n,]+/)
        .map((item) => item.trim())
        .filter(Boolean),
    [target],
  );
  const headerConfigured =
    headers.trim().length > 0 ||
    secondaryHeaders.trim().length > 0 ||
    ssrfCanaryUrl.trim().length > 0;
  const proxyURL = useMemo(
    () =>
      buildProxyURL(
        proxyType,
        proxyHost,
        proxyPort,
        proxyUsername,
        proxyPassword,
      ),
    [proxyType, proxyHost, proxyPort, proxyUsername, proxyPassword],
  );
  const proxyConfigured = proxyEnabled && proxyURL.length > 0;
  const aiConfigured =
    enableAI &&
    (aiBaseURL.trim().length > 0 ||
      aiApiKey.trim().length > 0 ||
      aiModel.trim().length > 0);
  const fileLeakModes = useMemo(
    () => selectedFileLeakModes(activeChecks, riskLevel),
    [activeChecks, riskLevel],
  );
  const fileLeakConfigured =
    fileLeakBaseApiPath.trim().length > 0 ||
    fileLeakCustomDictInput.trim().length > 0 ||
    fileLeakModes.length > 0;
  const highRiskCount =
    (result?.summary?.critical || 0) + (result?.summary?.high || 0);
  const openProbeCount = useMemo(
    () => (result?.probes || []).filter((item) => item.risk === "open").length,
    [result],
  );

  useEffect(() => {
    if (!loading || taskId || progress >= 100) return;
    const startedAt = lastRunAt ? Date.parse(lastRunAt) : 0;
    if (startedAt > 0 && Date.now() - startedAt > 30 * 60 * 1000) {
      setLoading(false);
      setCurrentTarget("");
      return;
    }
    const timer = window.setInterval(
      () => setProgress((value) => Math.min(value + 2, 88)),
      1200,
    );
    return () => window.clearInterval(timer);
  }, [
    lastRunAt,
    loading,
    progress,
    setCurrentTarget,
    setLoading,
    setProgress,
    taskId,
  ]);

  useEffect(() => {
    if (!taskId || !loading) return;
    let stopped = false;
    const poll = async () => {
      try {
        const response =
          await apiService.siteBreakthrough.getTaskStatus(taskId);
        const data = response?.data?.data || response?.data;
        if (stopped || !data) return;
        setProgress(
          Math.max(1, Math.min(100, Number(data.progress || progress || 1))),
        );
        setCurrentTarget(
          data.current_target || data.message || "水洞模块任务运行中",
        );
        if (data.status === "completed") {
          const resultResp =
            await apiService.siteBreakthrough.getTaskResult(taskId);
          const completedResult = resultResp?.data?.data;
          if (completedResult) {
            const nextResult = completedResult as BreakthroughResult;
            setResult(nextResult);
            void persistentSet("misc-tool-result-single-target-breakthrough", nextResult, { compress: true });
          }
          setLoading(false);
          setTaskId("");
          setCurrentTarget("");
          setProgress(100);
          message.success("水洞模块完成，任务状态已从后端恢复");
          window.setTimeout(() => setProgress(0), 900);
        } else if (data.status === "failed" || data.status === "cancelled") {
          setLoading(false);
          setTaskId("");
          setCurrentTarget("");
          message.error(
            data.error || data.message || "水洞模块任务结束但未成功",
          );
          window.setTimeout(() => setProgress(0), 900);
        }
      } catch (error: any) {
        if (stopped) return;
        setLoading(false);
        setTaskId("");
        setCurrentTarget("");
        message.error(
          error?.response?.data?.message ||
            error?.message ||
            "任务状态恢复失败",
        );
      }
    };
    poll();
    const timer = window.setInterval(poll, 1800);
    return () => {
      stopped = true;
      window.clearInterval(timer);
    };
  }, [
    loading,
    message,
    progress,
    setCurrentTarget,
    setLoading,
    setProgress,
    setResult,
    setTaskId,
    taskId,
  ]);

  const handleModelPresetChange = (value: string) => {
    setAiModelPreset(value);
    if (value !== "__custom__") setAiModel(value);
  };

  const testProxy = async () => {
    if (!proxyURL) {
      message.warning("请先填写代理主机和端口");
      return;
    }
    setTestingProxy(true);
    try {
      const resp = await apiService.settings.testProxy(proxyURL);
      const data = resp?.data || resp;
      if (data.success) message.success("✅ 代理连接正常");
      else message.error(`❌ ${data.message || "代理连接失败"}`);
    } catch (error: any) {
      message.error(`代理测试失败: ${error?.message || "未知错误"}`);
    } finally {
      setTestingProxy(false);
    }
  };

  const toggleCheck = (item: string) => {
    setSelectedChecks((current) =>
      current.includes(item)
        ? current.filter((value) => value !== item)
        : [...current, item],
    );
  };

  const buildScanParams = () => ({
    target: batchTargets[0] || target,
    targets: batchTargets,
    headers,
    secondary_headers: secondaryHeaders,
    risk_level: riskLevel,
    max_requests: maxRequests,
    ssrf_canary_url: ssrfCanaryUrl,
    ai_base_url: aiBaseURL,
    ai_api_key: aiApiKey,
    ai_model: aiModel,
    proxy_enabled: proxyEnabled,
    proxy_url: proxyURL,
    proxy_type: proxyType,
    proxy_host: proxyHost,
    proxy_port: proxyPort,
    proxy_username: proxyUsername,
    proxy_password: proxyPassword,
    enable_ai: enableAI,
    timeout,
    concurrency,
    checks: activeChecks,
    file_leak_modes: fileLeakModes,
    file_leak_base_api_path: fileLeakBaseApiPath,
    file_leak_custom_dict: parseLines(fileLeakCustomDictInput),
    file_leak_dict_category: fileLeakDictCategory,
    file_leak_exclude_extensions: parseCsvStrings(fileLeakExcludeExtensionsInput),
    file_leak_exclude_status_codes: parseCsvNumbers(fileLeakExcludeStatusCodesInput),
  });

  const startScan = async () => {
    if (batchTargets.length === 0) {
      message.warning("请输入目标站点");
      return;
    }
    setLoading(true);
    setResult(null);
    void persistentSet("misc-tool-result-single-target-breakthrough", null, { compress: true });
    setLastRunAt(new Date().toISOString());
    setProgress(5);
    setCurrentTarget(batchTargets[0] || "任务启动中");
    try {
      const response =
        await apiService.siteBreakthrough.startTask(buildScanParams());
      const data = response.data?.data || response.data;
      if (response.data?.success && data?.task_id) {
        setTaskId(data.task_id);
        setProgress(Number(data.progress || 5));
        message.success(`水洞模块任务已启动：${batchTargets.length} 个目标`);
      } else {
        throw new Error(response.data?.message || "任务启动失败");
      }
    } catch (error: any) {
      setLoading(false);
      setTaskId("");
      setCurrentTarget("");
      setProgress(0);
      message.error(
        error?.response?.data?.message || error?.message || "扫描失败",
      );
    }
  };

  const cancelScan = async () => {
    const runningTask = taskId;
    setLoading(false);
    setCurrentTarget("");
    setTaskId("");
    setProgress(0);
    if (!runningTask) return;
    try {
      await apiService.siteBreakthrough.cancelTask(runningTask);
      message.success("水洞模块任务已取消");
    } catch (error: any) {
      message.warning(
        error?.response?.data?.message ||
          error?.message ||
          "本地已停止轮询，后端取消请求失败",
      );
    }
  };

  const exportDocx = () => {
    if (!result) return;
    const blob = createReportDocxBlob(result);
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `水洞模块报告-${safeFilePart(result.host || result.target || "target")}.docx`;
    link.click();
    URL.revokeObjectURL(url);
  };

  const visibleConfigPanel = activePanel || "targets";
  const configPanelTitle =
    visibleConfigPanel === "targets"
      ? "目标与运行配置"
      : visibleConfigPanel === "headers"
        ? "请求配置"
        : visibleConfigPanel === "checks"
          ? "检测选项"
          : visibleConfigPanel === "proxy"
            ? "代理配置"
            : visibleConfigPanel === "fileLeak"
              ? "文件泄漏高级配置"
              : visibleConfigPanel === "routes"
                ? "路由与接口发现"
                : "AI 检测配置";
  const configTabs: Array<{ key: Exclude<ConfigPanel, null>; label: string; badge?: string }> = [
    { key: "targets", label: "目标", badge: String(batchTargets.length) },
    { key: "headers", label: "请求", badge: headerConfigured ? "已配" : "未配" },
    { key: "checks", label: "检测", badge: `${activeChecks.length}/${CHECKS.length}` },
    { key: "fileLeak", label: "文件泄漏", badge: fileLeakModes.join("/") || "默认" },
    { key: "proxy", label: "代理", badge: proxyConfigured ? proxyType.toUpperCase() : "直连" },
    { key: "ai", label: "AI", badge: aiConfigured ? aiModel : enableAI ? "启用" : "关闭" },
    { key: "routes", label: "路由", badge: String(routeRecords.length) },
  ];

  return (
    <MiscResultsWorkspace
      title="水洞模块"
      meta={
        loading ? (
          <>
            <span>运行中</span>
            <span>{currentTarget || "准备中"}</span>
            <span>{progress}%</span>
          </>
        ) : result ? (
          <>
            <span>发现 {findings.length}</span>
            <span>开放 {openProbeCount}</span>
            <span>耗时 {result.elapsed_ms}ms</span>
          </>
        ) : (
          <span>待扫描</span>
        )
      }
      badges={
        <Tag
          color={highRiskCount > 0 ? "error" : result ? "success" : "default"}
        >
          {highRiskCount > 0
            ? `高危 ${highRiskCount}`
            : result
              ? "就绪"
              : "待命"}
        </Tag>
      }
      className="results-first-page single-target-breakthrough"
    >
        <div className="single-target-command-row misc-primary-toolbar">
          <label className="single-target-input-wrap">
            <span>目标</span>
            <input
              value={batchTargets[0] || ""}
              onChange={(event) => setTarget(event.target.value)}
              placeholder="https://target.com"
              className="misc-plain-input"
            />
          </label>
          <button
            type="button"
            onClick={loading ? cancelScan : startScan}
            className="misc-action-button misc-action-button-primary misc-fileleak-button single-target-start-btn"
          >
            {loading
              ? "停止任务"
              : `开始渗透${batchTargets.length > 1 ? `(${batchTargets.length})` : ""}`}
          </button>
          <button
            type="button"
            onClick={() => setActivePanel(activePanel ? null : "targets")}
            className="misc-action-button misc-fileleak-button single-target-config-button"
          >
            配置
            <span>{activeChecks.length}/{CHECKS.length}</span>
          </button>
          <button
            type="button"
            onClick={exportDocx}
            disabled={!result}
            className="misc-action-button misc-fileleak-button"
          >
            导出报告
          </button>
        </div>

        {activePanel ? (
          <div className="single-target-floating-panel">
            <div className="single-target-floating-panel-head">
              <strong>{configPanelTitle}</strong>
              <button
                type="button"
                onClick={() => setActivePanel(null)}
                className="misc-action-button misc-fileleak-button"
              >
                收起
              </button>
            </div>
            <div className="single-target-config-tabs">
              {configTabs.map((item) => (
                <button
                  key={item.key}
                  type="button"
                  onClick={() => setActivePanel(item.key)}
                  className={visibleConfigPanel === item.key ? "active" : ""}
                >
                  <span>{item.label}</span>
                  {item.badge ? <em>{item.badge}</em> : null}
                </button>
              ))}
            </div>

            {visibleConfigPanel === "targets" ? (
              <div className="single-target-target-panel">
                <label>
                  <span>目标列表</span>
                  <textarea
                    value={target}
                    onChange={(event) => setTarget(event.target.value)}
                    placeholder={
                      "https://a.example.com\nhttps://b.example.com\n也支持逗号分隔"
                    }
                    className="misc-plain-textarea single-target-target-textarea"
                  />
                </label>
                <div className="single-target-target-aside">
                  <strong>{batchTargets.length}</strong>
                  <span>个目标</span>
                  <button
                    type="button"
                    onClick={() => setTarget("")}
                    disabled={!target.trim()}
                    className="misc-action-button misc-fileleak-button"
                  >
                    清空
                  </button>
                </div>
                <label className="single-target-number-wrap single-target-config-number">
                  <span>超时</span>
                  <input
                    type="number"
                    min={3}
                    max={45}
                    value={timeout}
                    onChange={(event) => setTimeoutValue(Number(event.target.value))}
                    className="misc-plain-input"
                  />
                </label>
                <label className="single-target-number-wrap single-target-config-number">
                  <span>并发</span>
                  <input
                    type="number"
                    min={2}
                    max={32}
                    value={concurrency}
                    onChange={(event) => setConcurrency(Number(event.target.value))}
                    className="misc-plain-input"
                  />
                </label>
              </div>
            ) : null}

            {visibleConfigPanel === "headers" ? (
              <div className="single-target-agent-grid single-target-agent-grid--headers">
                <label>
                  <span>主身份请求头</span>
                  <textarea
                    value={headers}
                    onChange={(event) => setHeaders(event.target.value)}
                    placeholder={
                      "Cookie: SESSION_A=xxx\nAuthorization: Bearer xxx"
                    }
                    className="misc-plain-textarea single-target-header-input"
                  />
                </label>
                <label>
                  <span>第二身份请求头（越权检测）</span>
                  <textarea
                    value={secondaryHeaders}
                    onChange={(event) =>
                      setSecondaryHeaders(event.target.value)
                    }
                    placeholder={
                      "Cookie: SESSION_B=xxx\nAuthorization: Bearer yyy"
                    }
                    className="misc-plain-textarea single-target-header-input"
                  />
                </label>
                <label>
                  <span>SSRF Canary URL</span>
                  <input
                    value={ssrfCanaryUrl}
                    onChange={(event) => setSsrfCanaryUrl(event.target.value)}
                    placeholder="https://canary.example/hit"
                    className="misc-plain-input"
                  />
                </label>
                <button
                  type="button"
                  onClick={() => {
                    setHeaders("");
                    setSecondaryHeaders("");
                    setSsrfCanaryUrl("");
                  }}
                  disabled={!headerConfigured}
                  className="misc-action-button misc-fileleak-button"
                >
                  清空请求配置
                </button>
              </div>
            ) : null}

            {visibleConfigPanel === "checks" ? (
              <div className="single-target-check-groups single-target-check-groups--floating">
                {CHECK_GROUPS.map((group) => (
                  <div key={group.title} className="single-target-check-group">
                    <div className="single-target-check-group-title">
                      {group.title}
                    </div>
                    <div className="single-target-check-row">
                      {group.items.map((item) => (
                        <label
                          key={item}
                          className={`single-target-check ${selectedChecks.includes(item) ? "active" : ""}`}
                        >
                          <input
                            type="checkbox"
                            checked={activeChecks.includes(item)}
                            onChange={() => toggleCheck(item)}
                          />
                          <span>{item}</span>
                          {INHERITED_CHECKS.has(item) ? <em>继承</em> : null}
                          {FILE_LEAK_CHECKS.has(item) ? <em>文件泄漏</em> : null}
                          {[
                            "越权检测",
                            "SQL注入",
                            "XSS",
                            "任意文件读取",
                            "SSRF",
                            "开放重定向",
                            "文件上传",
                          ].includes(item) ? (
                            <em>Agentic</em>
                          ) : null}
                        </label>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            ) : null}

            {visibleConfigPanel === "routes" ? (
              <div className="single-target-route-panel">
                <section>
                  <div className="single-target-route-section-title">
                    <span>JS 文件</span>
                    <em>{routeInsights.jsFiles.length}</em>
                  </div>
                  <div className="single-target-route-detail-list">
                    {routeInsights.jsFiles.length === 0 ? (
                      <div className="tool-empty-state">暂无 JS 文件记录</div>
                    ) : (
                      routeInsights.jsFiles.slice(0, 120).map((item) => (
                        <div
                          key={`js-${item.value}`}
                          className="single-target-route-detail-row"
                        >
                          <b>JS</b>
                          <span title={item.value}>{item.value}</span>
                        </div>
                      ))
                    )}
                  </div>
                </section>
                <section>
                  <div className="single-target-route-section-title">
                    <span>API 路由 & AI Fuzz</span>
                    <em>{routeInsights.apiRoutes.length}</em>
                  </div>
                  <div className="single-target-route-detail-list">
                    {routeInsights.apiRoutes.length === 0 ? (
                      <div className="tool-empty-state">
                        暂无 API / Fuzz 记录
                      </div>
                    ) : (
                      routeInsights.apiRoutes.slice(0, 180).map((item) => (
                        <div
                          key={`api-${item.type}-${item.value}`}
                          className={`single-target-route-detail-row ${item.probe?.risk === "open" ? "is-open" : ""}`}
                        >
                          <b>{item.type === "推测" ? "Fuzz" : "API"}</b>
                          <span title={item.value}>{item.value}</span>
                          <i>{item.probe?.status_code || "-"}</i>
                          <i>{item.probe?.length ?? "-"}</i>
                          <small title={item.probe?.note || ""}>
                            {truncateMiddle(
                              item.probe?.note ||
                                (item.type === "推测"
                                  ? "AI Fuzz 已生成，等待探测响应"
                                  : "未探测/无响应摘要"),
                              96,
                            )}
                          </small>
                        </div>
                      ))
                    )}
                  </div>
                </section>
                <section>
                  <div className="single-target-route-section-title">
                    <span>敏感信息</span>
                    <em>{routeInsights.sensitive.length}</em>
                  </div>
                  <div className="single-target-route-detail-list">
                    {routeInsights.sensitive.length === 0 ? (
                      <div className="tool-empty-state">暂无敏感信息记录</div>
                    ) : (
                      routeInsights.sensitive
                        .slice(0, 120)
                        .map((item, index) => (
                          <div
                            key={`sensitive-${item.path}-${index}`}
                            className="single-target-sensitive-row"
                          >
                            <b>{item.module}</b>
                            <span title={item.path}>{item.path}</span>
                            <strong>{item.title}</strong>
                            <small title={item.evidence}>
                              {truncateMiddle(item.evidence, 120)}
                            </small>
                          </div>
                        ))
                    )}
                  </div>
                </section>
              </div>
            ) : null}

            {visibleConfigPanel === "fileLeak" ? (
              <div className="single-target-agent-grid single-target-agent-grid--file-leak">
                <label>
                  <span>Base API Path</span>
                  <input
                    value={fileLeakBaseApiPath}
                    onChange={(event) =>
                      setFileLeakBaseApiPath(event.target.value)
                    }
                    placeholder="/api 或 /admin-next"
                    className="misc-plain-input"
                  />
                </label>
                <label>
                  <span>字典分类</span>
                  <input
                    value={fileLeakDictCategory}
                    onChange={(event) =>
                      setFileLeakDictCategory(event.target.value)
                    }
                    placeholder="custom"
                    className="misc-plain-input"
                  />
                </label>
                <label>
                  <span>排除后缀</span>
                  <input
                    value={fileLeakExcludeExtensionsInput}
                    onChange={(event) =>
                      setFileLeakExcludeExtensionsInput(event.target.value)
                    }
                    placeholder=".jpg,.jpeg,.png,.css,.js"
                    className="misc-plain-input"
                  />
                </label>
                <label>
                  <span>排除状态码</span>
                  <input
                    value={fileLeakExcludeStatusCodesInput}
                    onChange={(event) =>
                      setFileLeakExcludeStatusCodesInput(event.target.value)
                    }
                    placeholder="404,403,500,503,412,418"
                    className="misc-plain-input"
                  />
                </label>
                <label className="single-target-file-leak-dict">
                  <span>自定义字典（一行一个路径）</span>
                  <textarea
                    value={fileLeakCustomDictInput}
                    onChange={(event) =>
                      setFileLeakCustomDictInput(event.target.value)
                    }
                    placeholder={"/api/config\n/.env.local\n/admin/backup.zip"}
                    className="misc-plain-textarea single-target-header-input"
                  />
                </label>
                <div className="single-target-file-leak-summary">
                  <strong>执行模式</strong>
                  <span>{fileLeakModes.join(" / ") || "自适应默认"}</span>
                  <em>复用 misc 文件泄漏能力；AI 分析固定关闭。</em>
                </div>
              </div>
            ) : null}

            {visibleConfigPanel === "proxy" ? (
              <div className="single-target-agent-grid single-target-agent-grid--proxy">
                <label className="single-target-ai-switch">
                  <input
                    type="checkbox"
                    checked={proxyEnabled}
                    onChange={(event) => setProxyEnabled(event.target.checked)}
                  />
                  <span>启用代理</span>
                </label>
                <label>
                  <span>代理类型</span>
                  <select
                    value={proxyType}
                    onChange={(event) => setProxyType(event.target.value)}
                    className="misc-plain-input"
                  >
                    <option value="http">HTTP</option>
                    <option value="https">HTTPS</option>
                    <option value="socks5">SOCKS5</option>
                  </select>
                </label>
                <label>
                  <span>代理主机</span>
                  <input
                    value={proxyHost}
                    onChange={(event) => setProxyHost(event.target.value)}
                    placeholder="127.0.0.1"
                    className="misc-plain-input"
                  />
                </label>
                <label>
                  <span>端口</span>
                  <input
                    type="number"
                    min={1}
                    max={65535}
                    value={proxyPort}
                    onChange={(event) =>
                      setProxyPort(Number(event.target.value))
                    }
                    className="misc-plain-input"
                  />
                </label>
                <label>
                  <span>用户名</span>
                  <input
                    value={proxyUsername}
                    onChange={(event) => setProxyUsername(event.target.value)}
                    placeholder="可选"
                    className="misc-plain-input"
                  />
                </label>
                <label>
                  <span>密码</span>
                  <input
                    value={proxyPassword}
                    onChange={(event) => setProxyPassword(event.target.value)}
                    placeholder="可选"
                    type="password"
                    className="misc-plain-input"
                  />
                </label>
                <div className="single-target-proxy-test-card">
                  <span>代理地址：{proxyURL || "-"}</span>
                  <button
                    type="button"
                    onClick={testProxy}
                    disabled={testingProxy || !proxyURL}
                    className="misc-action-button misc-action-button-primary misc-fileleak-button"
                  >
                    {testingProxy ? "测试中" : "测试代理"}
                  </button>
                </div>
              </div>
            ) : null}

            {visibleConfigPanel === "ai" ? (
              <div className="single-target-agent-grid single-target-agent-grid--ai">
                <label className="single-target-ai-switch">
                  <input
                    type="checkbox"
                    checked={enableAI}
                    onChange={(event) => setEnableAI(event.target.checked)}
                  />
                  <span>启用 AI Agent 规划/复核</span>
                </label>
                <label>
                  <span>AI Base URL</span>
                  <input
                    value={aiBaseURL}
                    onChange={(event) => setAiBaseURL(event.target.value)}
                    placeholder="https://api.openai.com/v1"
                    className="misc-plain-input"
                  />
                </label>
                <label>
                  <span>API Key</span>
                  <input
                    value={aiApiKey}
                    onChange={(event) => setAiApiKey(event.target.value)}
                    placeholder="sk-..."
                    type="password"
                    className="misc-plain-input"
                  />
                </label>
                <label>
                  <span>模型选择</span>
                  <select
                    value={aiModelPreset}
                    onChange={(event) =>
                      handleModelPresetChange(event.target.value)
                    }
                    className="misc-plain-input"
                  >
                    {AI_MODEL_OPTIONS.map((item) => (
                      <option key={item.value} value={item.value}>
                        {item.label}
                      </option>
                    ))}
                  </select>
                </label>
                <label>
                  <span>模型名称</span>
                  <input
                    value={aiModel}
                    onChange={(event) => {
                      setAiModel(event.target.value);
                      setAiModelPreset("__custom__");
                    }}
                    placeholder="gpt-4.1 / deepseek-chat / glm-4"
                    className="misc-plain-input"
                  />
                </label>
                <label>
                  <span>最大探测请求</span>
                  <input
                    type="number"
                    min={40}
                    max={1200}
                    value={maxRequests}
                    onChange={(event) =>
                      setMaxRequests(Number(event.target.value))
                    }
                    className="misc-plain-input"
                  />
                </label>
                <label>
                  <span>风险等级</span>
                  <select
                    value={riskLevel}
                    onChange={(event) => setRiskLevel(event.target.value)}
                    className="misc-plain-input"
                  >
                    <option value="safe">安全</option>
                    <option value="standard">标准</option>
                    <option value="aggressive">激进</option>
                  </select>
                </label>
              </div>
            ) : null}
          </div>
        ) : null}

        {loading ? (
          <div className="single-target-resume-strip">
            <Progress percent={progress} size="small" status="active" />
            <span>
              {currentTarget ||
                "水洞模块任务运行中，后端任务ID已持久化，切换页面后会自动恢复"}
            </span>
          </div>
        ) : null}

        <div className="single-target-main-grid">
          <section className="single-target-panel single-target-findings">
            <div className="single-target-panel-title">
              <span>风险发现</span>
              <span>{findings.length}</span>
            </div>
            <div className="single-target-scroll-list">
              {findings.length === 0 ? (
                <div className="tool-empty-state">暂无发现</div>
              ) : (
                findings.map((item, index) => (
                  <article
                    key={`${item.id}-${index}`}
                    className="single-target-finding-card"
                  >
                    <div className="single-target-finding-head">
                      <span
                        className={`single-target-severity ${severityClass[item.severity] || severityClass.info}`}
                      >
                        {severityLabel[item.severity] || item.severity}
                      </span>
                      <strong>{item.title}</strong>
                      <em>{item.module}</em>
                    </div>
                    <div className="single-target-finding-target">
                      {item.target}
                    </div>
                    <div className="single-target-finding-copy">
                      {item.evidence}
                    </div>
                    <div className="single-target-finding-advice">
                      {item.advice}
                    </div>
                  </article>
                ))
              )}
            </div>
          </section>

          <section className="single-target-panel">
            <div className="single-target-panel-title">
              <span>路径探测</span>
              <span>{result?.probes?.length || 0}</span>
            </div>
            <div className="single-target-table-scroll">
              <table className="single-target-table">
                <thead>
                  <tr>
                    <th>状态</th>
                    <th>长度</th>
                    <th>耗时</th>
                    <th>URL</th>
                  </tr>
                </thead>
                <tbody>
                  {(result?.probes || []).slice(0, 220).map((item, index) => (
                    <tr
                      key={`${item.url}-${index}`}
                      className={item.risk === "open" ? "is-open" : ""}
                    >
                      <td>{item.status_code}</td>
                      <td>{item.length}</td>
                      <td>{item.duration_ms}ms</td>
                      <td title={item.note}>{item.url}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          <section className="single-target-panel single-target-side-grid">
            <div className="single-target-mini-card">
              <div className="single-target-panel-title">
                <span>解析 · 信息收集</span>
                <span>{result?.ip_addresses?.length || 0}</span>
              </div>
              <div className="single-target-chip-list">
                {(result?.ip_addresses || []).map((ip) => (
                  <span key={ip}>{ip}</span>
                ))}
              </div>
            </div>
            <div className="single-target-mini-card">
              <div className="single-target-panel-title">
                <span>端口 · 端口扫描</span>
                <span>{result?.open_ports?.length || 0}</span>
              </div>
              <div className="single-target-chip-list">
                {(result?.open_ports || []).map((port) => (
                  <span key={port}>{port}</span>
                ))}
              </div>
            </div>
            <div className="single-target-mini-card single-target-grow-card">
              <div className="single-target-panel-title">
                <span>指纹 · 指纹库</span>
                <span>{result?.fingerprints?.length || 0}</span>
              </div>
              <div className="single-target-scroll-list compact">
                {(result?.fingerprints || []).map((item, index) => (
                  <div
                    key={`${item.name}-${index}`}
                    className="single-target-kv-row"
                  >
                    <span>{item.name}</span>
                    <em>{item.category || "-"}</em>
                  </div>
                ))}
              </div>
            </div>
            <button
              type="button"
              onClick={() =>
                setActivePanel(activePanel === "routes" ? null : "routes")
              }
              className="single-target-mini-card single-target-grow-card single-target-route-trigger"
            >
              <div className="single-target-panel-title">
                <span>路由记录</span>
                <span>{routeRecords.length}</span>
              </div>
              <div className="single-target-route-metrics">
                <em>JS {routeInsights.jsFiles.length}</em>
                <em>API/Fuzz {routeInsights.apiRoutes.length}</em>
                <em>敏感 {routeInsights.sensitive.length}</em>
                {result?.file_leak_task_id ? (
                  <em>文件泄漏任务 #{result.file_leak_task_id}</em>
                ) : null}
              </div>
              <div className="single-target-scroll-list compact">
                {routeRecords.slice(0, 160).map((route) => (
                  <div
                    key={`${route.type}-${route.value}`}
                    className="single-target-route-row"
                  >
                    <em>{route.type}</em>
                    <span>{route.value}</span>
                  </div>
                ))}
              </div>
            </button>
          </section>
        </div>
    </MiscResultsWorkspace>
  );
}
