"use client";

import React, { useEffect, useMemo, useState } from "react";
import {
  App,
  Button,
  Card,
  Form,
  Input,
  Select,
  Space,
  Tag,
  Tooltip,
} from "antd";
import {
  CopyOutlined,
  DeleteOutlined,
  DownloadOutlined,
  ExperimentOutlined,
  FileTextOutlined,
  ImportOutlined,
  PlusOutlined,
} from "@ant-design/icons";
import apiService from "../../api/apiService";
import { usePersistentStateEx } from "@/hooks/usePersistentState";
import { copyTextToClipboard } from "@/utils/clipboard";

const { TextArea } = Input;
const { Option } = Select;

type MatcherType = "status" | "body" | "header";
type MatchType = "包含匹配" | "正则匹配";

interface MatchCondition {
  id: number;
  type: MatcherType;
  matchType: MatchType;
  content: string;
}

interface RequestStep {
  id: number;
  name: string;
  rawRequest: string;
  matchersCondition: "and" | "or";
  matchConditions: MatchCondition[];
  extractors: string;
}

interface POCFormData {
  pocId: string;
  name: string;
  author: string;
  severity: string;
  description: string;
  reference: string;
  tags: string;
}

const POC_GENERATOR_STORAGE_PREFIX = "vulnerabilities:poc-generator";
const DEFAULT_REQUEST =
  "GET / HTTP/1.1\nHost: {{Hostname}}\nUser-Agent: Mozilla/5.0\n\n";
const DEFAULT_EXTRACTORS =
  '# 示例：提取响应中的token，下一步可用 {{token}} 引用\n# - type: regex\n#   name: token\n#   part: body\n#   group: 1\n#   regex:\n#     - "token=([a-zA-Z0-9_-]+)"';
const DEFAULT_FORM_DATA: POCFormData = {
  pocId: "",
  name: "",
  author: "",
  severity: "info",
  description: "",
  reference: "",
  tags: "",
};

const BUILTIN_VARIABLES = [
  { name: "{{BaseURL}}", desc: "完整基础URL，如 http://example.com" },
  { name: "{{RootURL}}", desc: "根URL" },
  { name: "{{Hostname}}", desc: "目标主机名，raw 请求 Host 常用" },
  { name: "{{Host}}", desc: "主机" },
  { name: "{{Port}}", desc: "端口" },
  { name: "{{Path}}", desc: "路径" },
  { name: "{{randstr}}", desc: "随机字符串" },
  { name: "{{interactsh-url}}", desc: "OOB/反连地址" },
  { name: "{{token}}", desc: "示例：由上一步 extractor name: token 生成" },
];

function yamlQuote(value: string) {
  return JSON.stringify(value || "");
}

function indentBlock(value: string, spaces: number) {
  const prefix = " ".repeat(spaces);
  return (value || "")
    .split("\n")
    .map((line) => prefix + line)
    .join("\n");
}

function normalizeRawRequest(value?: string) {
  const normalized = String(value || DEFAULT_REQUEST).replace(/\r\n/g, "\n");
  const lines = normalized.split("\n");
  const hasHostHeader = lines.some((line) => /^host\s*:/i.test(line.trim()));
  if (hasHostHeader) return normalized;
  const firstContentIndex = lines.findIndex((line) => line.trim());
  const insertAt = firstContentIndex >= 0 ? firstContentIndex + 1 : 0;
  lines.splice(insertAt, 0, "Host: {{Hostname}}");
  return lines.join("\n");
}

function defaultStep(index: number): RequestStep {
  return {
    id: Date.now() + index,
    name: `请求 ${index}`,
    rawRequest: DEFAULT_REQUEST,
    matchersCondition: "and",
    matchConditions: [],
    extractors: "",
  };
}

function sanitizeRequestSteps(steps: RequestStep[]): RequestStep[] {
  if (!Array.isArray(steps) || steps.length === 0) return [defaultStep(1)];
  return steps.map((step, index): RequestStep => ({
    ...step,
    id: typeof step.id === "number" ? step.id : Date.now() + index + 1,
    name: step.name || `请求 ${index + 1}`,
    rawRequest: step.rawRequest || DEFAULT_REQUEST,
    extractors: step.extractors || "",
    matchersCondition: step.matchersCondition === "or" ? "or" : "and",
    matchConditions: Array.isArray(step.matchConditions)
      ? step.matchConditions.map((matcher, matcherIndex): MatchCondition => ({
          id:
            typeof matcher?.id === "number"
              ? matcher.id
              : Date.now() + index * 100 + matcherIndex,
          type:
            matcher?.type === "body" || matcher?.type === "header"
              ? matcher.type
              : "status",
          matchType:
            matcher?.matchType === "正则匹配" ? "正则匹配" : "包含匹配",
          content: String(matcher?.content || ""),
        }))
      : [],
  }));
}

export default function POCGenerator() {
  const { message } = App.useApp();
  const [form] = Form.useForm<POCFormData>();
  const [formData, setFormData, clearFormData, formMeta] =
    usePersistentStateEx<POCFormData>(
      `${POC_GENERATOR_STORAGE_PREFIX}:form`,
      DEFAULT_FORM_DATA,
      { driver: "indexeddb", debounceMs: 200, compress: true },
    );
  const [yamlContent, setYamlContent, clearYamlContent] = usePersistentStateEx(
    `${POC_GENERATOR_STORAGE_PREFIX}:yaml-content`,
    "",
    { driver: "indexeddb", debounceMs: 200, compress: true },
  );
  const [requestSteps, setRequestSteps, clearRequestSteps, requestStepsMeta] =
    usePersistentStateEx<RequestStep[]>(
      `${POC_GENERATOR_STORAGE_PREFIX}:request-steps`,
      [defaultStep(1)],
      { driver: "indexeddb", debounceMs: 200, compress: true },
    );
  const [cacheHydrated, setCacheHydrated] = useState(false);

  const effectiveFormData = useMemo(
    () => ({ ...DEFAULT_FORM_DATA, ...formData }),
    [formData],
  );

  const generatedVariables = useMemo(() => {
    const names = new Set<string>();
    for (const step of requestSteps) {
      const re = /name:\s*([a-zA-Z_][a-zA-Z0-9_-]*)/g;
      let match: RegExpExecArray | null;
      while ((match = re.exec(step.extractors || ""))) {
        names.add(`{{${match[1]}}}`);
      }
    }
    return Array.from(names);
  }, [requestSteps]);

  const updateStep = (id: number, updates: Partial<RequestStep>) => {
    setRequestSteps((prev) =>
      prev.map((step) => (step.id === id ? { ...step, ...updates } : step)),
    );
  };

  const addStep = () =>
    setRequestSteps((prev) => [...prev, defaultStep(prev.length + 1)]);

  const removeStep = (id: number) =>
    setRequestSteps((prev) =>
      prev.length > 1 ? prev.filter((step) => step.id !== id) : prev,
    );

  const addMatcher = (stepId: number) => {
    setRequestSteps((prev) =>
      prev.map((step) =>
        step.id === stepId
          ? {
              ...step,
              matchConditions: [
                ...step.matchConditions,
                {
                  id: Date.now(),
                  type: "status",
                  matchType: "包含匹配",
                  content: "200",
                },
              ],
            }
          : step,
      ),
    );
  };

  const updateMatcher = (
    stepId: number,
    matcherId: number,
    updates: Partial<MatchCondition>,
  ) => {
    setRequestSteps((prev) =>
      prev.map((step) =>
        step.id === stepId
          ? {
              ...step,
              matchConditions: step.matchConditions.map((matcher) =>
                matcher.id === matcherId ? { ...matcher, ...updates } : matcher,
              ),
            }
          : step,
      ),
    );
  };

  const removeMatcher = (stepId: number, matcherId: number) => {
    setRequestSteps((prev) =>
      prev.map((step) =>
        step.id === stepId
          ? {
              ...step,
              matchConditions: step.matchConditions.filter(
                (matcher) => matcher.id !== matcherId,
              ),
            }
          : step,
      ),
    );
  };

  const generateMatchers = (step: RequestStep) => {
    const matchers = step.matchConditions.filter((matcher) =>
      matcher.content.trim(),
    );
    if (matchers.length === 0) return "";

    let output =
      `    matchers-condition: ${step.matchersCondition}\n` +
      `    matchers:\n`;

    for (const matcher of matchers) {
      if (matcher.type === "status") {
        const codes = matcher.content
          .split(",")
          .map((item) => item.trim())
          .filter(Boolean);
        output +=
          `      - type: status\n` +
          `        status:\n` +
          `${codes.map((code) => `          - ${code}`).join("\n")}\n`;
        continue;
      }

      const nucleiType = matcher.matchType === "正则匹配" ? "regex" : "word";
      output +=
        `      - type: ${nucleiType}\n` +
        `        part: ${matcher.type}\n`;
      if (nucleiType === "word") {
        output +=
          `        words:\n` +
          `          - ${yamlQuote(matcher.content)}\n` +
          `        condition: and\n`;
      } else {
        output +=
          `        regex:\n` +
          `          - ${yamlQuote(matcher.content)}\n`;
      }
    }

    return output;
  };

  const generateYAML = (
    values: POCFormData = effectiveFormData,
    steps: RequestStep[] = requestSteps,
  ) => {
    const tags = values.tags
      ? values.tags
          .split(",")
          .map((tag) => tag.trim())
          .filter(Boolean)
      : [];

    let pocId = values.pocId || "unnamed-poc";
    if (!values.pocId && values.name) {
      const sanitized = values.name
        .toLowerCase()
        .replace(/\s+/g, "-")
        .replace(/[^a-z0-9-]/g, "");
      pocId = sanitized || `poc-${Date.now()}`;
    }

    const references = values.reference
      ? `\n  reference:\n${values.reference
          .split("\n")
          .map((item) => item.trim())
          .filter(Boolean)
          .map((item) => `    - ${item}`)
          .join("\n")}`
      : "";

    let yaml = `id: ${pocId}\n\ninfo:\n  name: ${values.name || ""}\n  author: ${values.author || ""}\n  severity: ${values.severity || "info"}`;
    if (values.description) {
      yaml += `\n  description: ${yamlQuote(values.description)}`;
    }
    yaml += references;
    if (tags.length > 0) {
      yaml += `\n  tags: ${tags.join(",")}`;
    }
    yaml += `\n\nhttp:\n`;

    steps.forEach((step) => {
      yaml += `  - raw:\n      - |\n${indentBlock(normalizeRawRequest(step.rawRequest || DEFAULT_REQUEST), 8)}\n`;
      yaml += generateMatchers(step);
      const extractor = (step.extractors || "")
        .split("\n")
        .filter((line) => !line.trim().startsWith("#"))
        .join("\n")
        .trim();
      if (extractor) {
        yaml += `    extractors:\n${indentBlock(extractor, 6)}\n`;
      }
    });

    return yaml;
  };

  useEffect(() => {
    if (!formMeta.hydrated || !requestStepsMeta.hydrated || cacheHydrated) return;
    form.setFieldsValue(effectiveFormData);
    setCacheHydrated(true);
  }, [
    cacheHydrated,
    effectiveFormData,
    form,
    formMeta.hydrated,
    requestStepsMeta.hydrated,
  ]);

  useEffect(() => {
    if (!cacheHydrated) return;
    const sanitizedSteps = sanitizeRequestSteps(requestSteps);
    if (JSON.stringify(sanitizedSteps) !== JSON.stringify(requestSteps)) {
      setRequestSteps(sanitizedSteps);
      return;
    }
    setYamlContent(generateYAML(effectiveFormData, sanitizedSteps));
    // generateYAML 只依赖当前 render 中的 effectiveFormData / requestSteps；
    // 这里显式控制依赖，避免函数引用变化导致无意义重复写缓存。
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [cacheHydrated, effectiveFormData, requestSteps, setRequestSteps, setYamlContent]);

  const copyToClipboard = async () => {
    const ok = await copyTextToClipboard(yamlContent);
    ok ? message.success("YAML内容已复制到剪贴板") : message.error("复制失败");
  };

  const importPOC = async () => {
    if (!yamlContent.trim()) return message.error("请先生成POC内容");
    try {
      const response = await apiService.poc.importYAML({
        yaml_content: yamlContent,
        name: effectiveFormData.name || "未命名POC",
      });
      response.data?.success
        ? message.success("POC已成功导入到系统")
        : message.error(response.data?.message || "POC导入失败");
    } catch (error) {
      console.error("导入POC时发生错误:", error);
      message.error("POC导入失败，请检查网络连接");
    }
  };

  const testPOC = () => {
    const currentFormData = {
      ...DEFAULT_FORM_DATA,
      ...effectiveFormData,
      ...(form.getFieldsValue() as POCFormData),
    };
    const sanitizedSteps = sanitizeRequestSteps(requestSteps);
    const testContent = generateYAML(currentFormData, sanitizedSteps);
    if (!testContent.trim()) return message.error("请先生成POC内容");
    if (testContent !== yamlContent) setYamlContent(testContent);
    const testInfo = {
      name: currentFormData.name || "未命名POC",
      author: currentFormData.author || "未知作者",
      severity: currentFormData.severity || "info",
    };
    localStorage.setItem("poc_test_content", testContent);
    localStorage.setItem("poc_test_info", JSON.stringify(testInfo));
    window.history.pushState({}, "", "/vulnerabilities?tab=engine");
    window.dispatchEvent(new PopStateEvent("popstate"));
    window.dispatchEvent(new CustomEvent("switchToTab", { detail: "engine" }));
    window.dispatchEvent(
      new CustomEvent("pocTestContentReady", {
        detail: { content: testContent, info: testInfo },
      }),
    );
    message.success("正在跳转到漏洞引擎进行测试...");
  };

  const downloadYAML = () => {
    const filename = `${effectiveFormData.name?.toLowerCase().replace(/\s+/g, "-") || "poc"}.yaml`;
    const blob = new Blob([yamlContent], { type: "text/yaml" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
    message.success("YAML文件已下载");
  };

  const clearGeneratorCache = () => {
    clearFormData();
    clearYamlContent();
    clearRequestSteps();
    form.setFieldsValue(DEFAULT_FORM_DATA);
    setRequestSteps([defaultStep(1)]);
    setYamlContent("");
    message.success("POC生成内容已清空");
  };

  const variablePanel = (
    <div className="poc-generator-variable-panel">
      <div className="poc-generator-variable-title">基础变量 / 跨请求变量</div>
      <Space size={[6, 6]} wrap>
        {BUILTIN_VARIABLES.map((item) => (
          <Tooltip key={item.name} title={item.desc}>
            <Tag color="blue">{item.name}</Tag>
          </Tooltip>
        ))}
        {generatedVariables.map((item) => (
          <Tooltip
            key={item}
            title="由上方 extractor 自动提取，可在后续请求中引用"
          >
            <Tag color="green">{item}</Tag>
          </Tooltip>
        ))}
      </Space>
      <div className="poc-generator-variable-help">
        多请求按顺序执行：第 1 个请求 extractors 中定义 <code>name: token</code>{" "}
        后，第 2 个请求可在路径、Header、Body 中使用 <code>{"{{token}}"}</code>
        。
      </div>
    </div>
  );

  return (
    <div className="poc-generator-shell">
      <div className="poc-generator-grid">
        <div className="poc-generator-column">
          <Card
            className="poc-generator-card poc-generator-panel"
            styles={{
              body: {
                background: "transparent",
                padding: 0,
                height: "100%",
                overflow: "hidden",
              },
            }}
          >
            <div className="poc-generator-pane-body">
              <div className="poc-generator-form-scroll">
                <Form
                  form={form}
                  layout="horizontal"
                  initialValues={DEFAULT_FORM_DATA}
                  onValuesChange={(_, allValues) =>
                    setFormData({
                      ...DEFAULT_FORM_DATA,
                      ...(allValues as POCFormData),
                    })
                  }
                  labelCol={{ span: 5 }}
                  wrapperCol={{ span: 19 }}
                  colon={false}
                >
                  <Form.Item
                    label="POC ID"
                    name="pocId"
                    tooltip="唯一标识符：小写字母、数字、连字符"
                    normalize={(value) =>
                      value
                        ? value
                            .toLowerCase()
                            .replace(/\s+/g, "-")
                            .replace(/[^a-z0-9-]/g, "")
                        : value
                    }
                  >
                    <Input placeholder="例如: nacos-default-token-disclosure" />
                  </Form.Item>
                  <Form.Item
                    label="漏洞名称"
                    name="name"
                    rules={[{ required: true, message: "请输入漏洞名称" }]}
                  >
                    <Input placeholder="请输入漏洞名称" />
                  </Form.Item>
                  <Form.Item
                    label="作者"
                    name="author"
                    rules={[{ required: true, message: "请输入作者名称" }]}
                  >
                    <Input placeholder="请输入作者名称" />
                  </Form.Item>
                  <Form.Item label="严重程度" name="severity">
                    <Select>
                      <Option value="info">信息</Option>
                      <Option value="low">低危</Option>
                      <Option value="medium">中危</Option>
                      <Option value="high">高危</Option>
                      <Option value="critical">严重</Option>
                    </Select>
                  </Form.Item>
                  <Form.Item label="参考链接" name="reference">
                    <TextArea rows={2} placeholder="每行一个参考链接" />
                  </Form.Item>
                  <Form.Item label="标签" name="tags">
                    <Input placeholder="nacos, exposure, token" />
                  </Form.Item>
                  <Form.Item
                    label="描述"
                    name="description"
                    labelCol={{ span: 24 }}
                    wrapperCol={{ span: 24 }}
                  >
                    <TextArea rows={3} placeholder="漏洞描述" />
                  </Form.Item>
                </Form>

                {variablePanel}

                <div className="poc-generator-section-head">
                  <span>请求链</span>
                  <Button
                    type="primary"
                    size="small"
                    icon={<PlusOutlined />}
                    onClick={addStep}
                  >
                    添加请求
                  </Button>
                </div>

                {requestSteps.map((step, stepIndex) => (
                  <div
                    className="poc-item poc-generator-request-step"
                    key={step.id}
                  >
                    <div className="poc-generator-step-head">
                      <Space>
                        <Tag color="purple">Step {stepIndex + 1}</Tag>
                        <Input
                          value={step.name}
                          onChange={(e) =>
                            updateStep(step.id, { name: e.target.value })
                          }
                          style={{ width: 180 }}
                        />
                        <Select
                          value={step.matchersCondition}
                          onChange={(value) =>
                            updateStep(step.id, { matchersCondition: value })
                          }
                          style={{ width: 120 }}
                        >
                          <Option value="and">AND匹配</Option>
                          <Option value="or">OR匹配</Option>
                        </Select>
                      </Space>
                      <Button
                        danger
                        size="small"
                        icon={<DeleteOutlined />}
                        disabled={requestSteps.length <= 1}
                        onClick={() => removeStep(step.id)}
                      >
                        删除请求
                      </Button>
                    </div>

                    <div className="poc-generator-field-title">HTTP请求包</div>
                    <TextArea
                      value={step.rawRequest}
                      rows={8}
                      onChange={(e) =>
                        updateStep(step.id, { rawRequest: e.target.value })
                      }
                      placeholder="GET /path HTTP/1.1\nHost: {{Hostname}}"
                      style={{
                        fontFamily: "Monaco, Consolas, monospace",
                        fontSize: 12,
                      }}
                    />
                    <div className="poc-generator-request-help">
                      若未填写 Host 头，生成 YAML 时会自动补齐{" "}
                      <code>{"Host: {{Hostname}}"}</code>。
                    </div>

                    <div className="poc-generator-sub-head">
                      <span>匹配条件</span>
                      <Button size="small" onClick={() => addMatcher(step.id)}>
                        添加匹配
                      </Button>
                    </div>
                    {step.matchConditions.length === 0 ? (
                      <div className="poc-generator-empty">暂无匹配条件</div>
                    ) : (
                      <>
                        <div className="poc-generator-matcher-head">
                          <span>匹配位置</span>
                          <span>匹配方式</span>
                          <span>匹配内容</span>
                          <span>操作</span>
                        </div>
                        {step.matchConditions.map((matcher) => (
                          <div
                            className="poc-generator-matcher-row"
                            key={matcher.id}
                          >
                            <Select
                              value={matcher.type}
                              onChange={(value) =>
                                updateMatcher(step.id, matcher.id, {
                                  type: value,
                                })
                              }
                            >
                              <Option value="status">状态码</Option>
                              <Option value="body">响应体</Option>
                              <Option value="header">响应头</Option>
                            </Select>
                            <Select
                              value={matcher.matchType}
                              onChange={(value) =>
                                updateMatcher(step.id, matcher.id, {
                                  matchType: value,
                                })
                              }
                              disabled={matcher.type === "status"}
                            >
                              <Option value="包含匹配">包含匹配</Option>
                              <Option value="正则匹配">正则匹配</Option>
                            </Select>
                            <Input
                              value={matcher.content}
                              onChange={(e) =>
                                updateMatcher(step.id, matcher.id, {
                                  content: e.target.value,
                                })
                              }
                              placeholder={
                                matcher.type === "status" ? "200,302" : "匹配内容"
                              }
                            />
                            <Button
                              danger
                              size="small"
                              onClick={() => removeMatcher(step.id, matcher.id)}
                            >
                              删除
                            </Button>
                          </div>
                        ))}
                      </>
                    )}

                    <div className="poc-generator-field-title">
                      提取器（供后续请求使用，可选）
                    </div>
                    <TextArea
                      value={step.extractors || DEFAULT_EXTRACTORS}
                      onFocus={() => {
                        if (!step.extractors) {
                          updateStep(step.id, {
                            extractors: DEFAULT_EXTRACTORS,
                          });
                        }
                      }}
                      onChange={(e) =>
                        updateStep(step.id, { extractors: e.target.value })
                      }
                      rows={7}
                      style={{
                        fontFamily: "Monaco, Consolas, monospace",
                        fontSize: 12,
                      }}
                    />
                  </div>
                ))}
              </div>
            </div>
          </Card>
        </div>

        <div className="poc-generator-column">
          <Card
            title={
              <Space>
                <FileTextOutlined style={{ color: "var(--success)" }} />
                <span style={{ color: "var(--text-primary)" }}>
                  生成的POC YAML
                </span>
              </Space>
            }
            className="poc-generator-card poc-generator-panel"
            styles={{
              header: {
                background: "transparent",
                borderBottom: "1px solid var(--border)",
              },
              body: {
                background: "transparent",
                padding: 0,
                height: "100%",
                overflow: "hidden",
              },
            }}
            extra={
              <Space>
                <Button icon={<CopyOutlined />} onClick={copyToClipboard}>
                  复制
                </Button>
                <Button
                  icon={<ImportOutlined />}
                  onClick={importPOC}
                  type="primary"
                  className="poc-btn-success"
                >
                  导入POC
                </Button>
                <Button
                  icon={<ExperimentOutlined />}
                  onClick={testPOC}
                  className="poc-btn-warning"
                >
                  测试
                </Button>
                <Button
                  icon={<DownloadOutlined />}
                  onClick={downloadYAML}
                  className="poc-btn-purple"
                >
                  下载
                </Button>
                <Button danger onClick={clearGeneratorCache}>
                  清空缓存
                </Button>
              </Space>
            }
          >
            <div className="poc-generator-pane-body">
              <div className="poc-generator-preview-scroll">
                <pre
                  className="poc-yaml-preview"
                  style={{
                    margin: 0,
                    padding: "16px",
                    fontSize: "13px",
                    lineHeight: "1.4",
                    minHeight: "100%",
                    fontFamily: "Monaco, Consolas, monospace",
                  }}
                >
                  {yamlContent}
                </pre>
              </div>
            </div>
          </Card>
        </div>
      </div>
    </div>
  );
}
