'use client';

import React, { useState, useEffect, useRef, useCallback } from 'react';
import { useSessionState, persistSessionState } from '@/hooks/useSessionState';
import { formatResultData } from '../../../utils/formatUtils';
import { useTaskManager, TaskStatus } from '@/contexts/TaskManagerContext';
import {
  Table,
  Button,
  Input,
  InputNumber,
  Space,
  Tag,
  Tabs,
  App,
  Modal,
  Form,
  Select,
  Switch,
  Popconfirm,
  Card,
  List,
  Typography,
  Divider,
  Collapse,
  Spin,
  Progress,
  Tooltip
} from 'antd';
import {
  GlobalOutlined,
  LinkOutlined,
  SecurityScanOutlined,
  ApiOutlined,
  SafetyOutlined,
  BugOutlined,
  ToolOutlined,
  EditOutlined,
  DeleteOutlined,
  ImportOutlined,
  PlayCircleOutlined,
  CheckCircleOutlined,
  ExclamationCircleOutlined,
  CloseCircleOutlined,
  SettingOutlined,
  QuestionCircleOutlined
} from '@ant-design/icons';
import apiService from '../../api/apiService';
import { DebugLogger } from '../../../utils/debugLogger';
import { useThemeColors } from '../../../utils/themeUtils';
import { useDataCache, CACHE_KEYS } from '@/store/dataCache';
import { getApiBaseUrl } from '@/utils/apiConfig';
import { normalizeToolsResponse } from '../toolResponse';
import { useAsyncTask } from '@/hooks/useAsyncTask';

const { Search } = Input;
const { Text } = Typography;
const { Panel } = Collapse;

const DEFAULT_FILE_FILTER_INPUT = '.html,.htm,.jpg,.jpeg,.png';

const normalizeFilterInput = (value?: string) => {
  if (!value) return [];
  return value
    .split(/[,，\s]+/)
    .map((item) => {
      const trimmed = item.trim().toLowerCase();
      if (!trimmed) return '';
      return trimmed.startsWith('.') ? trimmed : `.${trimmed}`;
    })
    .filter(Boolean);
};

interface ToolTestResult {
  success: boolean;
  message: string;
  stdoutData?: string;  // 命令行输出数据
  fileData?: string;    // 文件提取数据
  error?: string;
  duration?: number;
  exitCode?: number;
  statusCode?: number;
  command?: string;
  execution_time?: number;
  output_truncated?: boolean;
  output_total_bytes?: number;
}

interface Tool {
  id: number;
  name: string;
  module: string;
  description: string;
  command: string;
  path: string;
  parameters: string;
  execution_type: string;
  enabled: boolean;
  accepted_data_types?: string[]; // 接受的数据类型
  output_data_types?: string[];   // 输出数据类型（支持多个）
  created_at: string;
  updated_at: string;

  // 外部工具配置 - 新字段
  tool_file_type?: string;      // 工具文件类型: exe/python/python3/java/java8/node/binary
  tool_file_name?: string;      // 工具文件名称
  tool_args?: string;           // 工具参数（支持占位符）

  // 外部工具配置 - 通用
  concurrency?: number;
  timeout?: number;
  output_type?: string;
  output_file_path?: string;    // 输出文件路径
  file_format?: string;
  extract_column?: string;
  extract_regex?: string;

  // 新增预设参数字段
  preset_params?: {
    // 通用参数
    timeout?: number;

    // 搜索引擎参数
    page_size?: number;
    size?: number;
    method?: string;

    // 指纹识别参数
    scan_mode?: string;
    confidence?: number;

    // 端口扫描参数
    scan_type?: string;
    port_range?: string;
    rate_limit?: number;

    // URL测活参数
    batch_size?: number;

    // 主域名搜集参数
    search_depth?: number;
    max_results?: number;
    source_engines?: string[];

    // 漏洞扫描参数
    scan_level?: string;
    poc_categories?: string[];
    verify_mode?: string;

    // 其他工具参数
    output_format?: string;
    max_execution_time?: number;

    [key: string]: any;
  };
}

const getPositiveToolId = (tool?: Pick<Tool, 'id'> | null): number | null => {
  const id = Number(tool?.id);
  return Number.isSafeInteger(id) && id > 0 ? id : null;
};

const isPersistedTool = (tool?: Pick<Tool, 'id'> | null) =>
  getPositiveToolId(tool) !== null;

// 工具分类定义
const toolCategories = [
  { key: 'domain-discovery', label: '主域名搜集', icon: <GlobalOutlined /> },
  { key: 'subdomain', label: '子域名&IP收集', icon: <LinkOutlined /> },
  { key: 'port-scan', label: '端口扫描', icon: <SecurityScanOutlined /> },
  { key: 'url-alive', label: 'URL测活', icon: <ApiOutlined /> },
  { key: 'fingerprint', label: '指纹识别', icon: <SafetyOutlined /> },
  { key: 'vulnerability', label: '漏洞扫描', icon: <BugOutlined /> },
  { key: 'other', label: '其他工具', icon: <ToolOutlined /> },
];

// 工具测试面板组件
const ToolTestPanel: React.FC<{
  tools: Tool[];
  externalSelectedTool?: Tool | null;
}> = ({ tools, externalSelectedTool }) => {
  const themeColors = useThemeColors();
  const { addTask, updateTask } = useTaskManager();
  const taskManagerIdRef = useRef<string | null>(null);
  const [selectedTool, setSelectedTool] = useSessionState<Tool | null>('tool_test_selected', null);
  const [testResult, setTestResult] = useSessionState<ToolTestResult | null>('tool_test_result', null);
  const [testing, setTesting] = useState(false);
  const [testParams, setTestParams] = useSessionState<string>('tool_test_params', '');
  const {
    loading: externalTesting,
    progress: externalProgress,
    statusMessage: externalStatusMessage,
    submit: submitExternalToolTest,
    cancel: cancelExternalToolTest,
    setCallbacks: setExternalToolCallbacks,
  } = useAsyncTask<any>('tools:external-test', { interval: 1500 });
  const isTesting = testing || externalTesting;

  // 根据工具模块获取参数提示 - 只显示主要目标参数
  const getParameterPlaceholder = (tool: Tool) => {
    const toolName = tool.name || '';

    if (toolName.includes('FOFA') || toolName.includes('Hunter') ||
        toolName.includes('Quark') || toolName.includes('Shodan') ||
        toolName.includes('ZoomEye')) {
      return "title='登录' && country='CN'\n（数量、字段等参数已在工具设置中预配置）";
    } else if (toolName.includes('端口扫描') || toolName.includes('Nmap')) {
      return "192.168.1.1\n（端口范围、线程数等参数已在工具设置中预配置）";
    } else if (toolName.includes('域名解析')) {
      return "example.com\n（记录类型等参数已在工具设置中预配置）";
    } else if (toolName.includes('URL存活') || toolName.includes('URL测活')) {
      return "https://www.baidu.com\nhttps://www.google.com\nhttps://httpstat.us/404\n（超时时间、请求方法等参数已在工具设置中预配置）";
    } else if (toolName.includes('指纹识别')) {
      return "https://example.com\n（扫描模式、置信度等参数已在工具设置中预配置）";
    } else if (toolName.includes('子域名')) {
      return "example.com\n（线程数、扫描方法等参数已在工具设置中预配置）";
    } else if (toolName.includes('ICP')) {
      return "西华大学\n或: baidu.com\n或: 京ICP备11000002号";
    } else if (toolName.includes('智能目标处理器')) {
      return "example.com\n192.168.1.1\nhttps://test.com\n某某公司";
    } else if (toolName.includes('URL资产构造器') || toolName.includes('URL构造')) {
      return "127.0.0.1\nwww.baidu.com\nexample.com";
    } else {
      return "输入主要参数（其他参数已在工具设置中预配置）";
    }
  };

  // 获取工具的简化默认参数
  const getSimpleDefaultParams = (tool: Tool) => {
    const toolName = tool.name || '';

    if (toolName.includes('FOFA') || toolName.includes('Hunter') ||
        toolName.includes('Quark') || toolName.includes('Shodan') ||
        toolName.includes('ZoomEye')) {
      return "title='登录' && country='CN'";
    } else if (toolName.includes('端口扫描') || toolName.includes('Nmap')) {
      // 从工具参数中读取默认扫描模式、自定义端口和测活配置
      try {
        const params = JSON.parse(tool.parameters || '{}');
        const scanMode = params.default_scan_mode;
        const customPorts = params.custom_ports;
        const preCheck = params.pre_check !== false; // 默认开启测活

        let result = '192.168.1.1';
        if (scanMode === 'custom' && customPorts) {
          result += `\nports:${customPorts}`;
        } else if (scanMode && scanMode !== 'custom') {
          result += `\nports:${scanMode}`;
        }
        if (preCheck) {
          result += '\npre_check:true';
        }
        return result;
      } catch (e) {
        // 解析失败，返回默认值（默认开启测活）
      }
      return "192.168.1.1\npre_check:true";
    } else if (toolName.includes('域名解析')) {
      return "baidu.com";
    } else if (toolName.includes('URL存活') || toolName.includes('URL测活')) {
      return "https://www.baidu.com\nhttps://www.google.com\nhttps://httpstat.us/404";
    } else if (toolName.includes('指纹识别')) {
      return "https://www.baidu.com";
    } else if (toolName.includes('子域名')) {
      return "baidu.com";
    } else if (toolName.includes('ICP')) {
      return "西华大学";
    } else if (toolName.includes('智能目标处理器')) {
      return "example.com\n192.168.1.1\nhttps://test.com";
    } else if (toolName.includes('URL资产构造器') || toolName.includes('URL构造')) {
      return "127.0.0.1\nwww.baidu.com\nexample.com";
    } else {
      return "default_value";
    }
  };

  // 根据工具模块获取友好的参数描述
  const getParameterDescription = (tool: Tool) => {
    const toolName = tool.name || '';

    if (toolName.includes('FOFA') || toolName.includes('Hunter') ||
        toolName.includes('Quark') || toolName.includes('Shodan') ||
        toolName.includes('ZoomEye')) {
      return "搜索引擎参数格式:\n" +
             "格式: 搜索语句 (使用引擎特定语法)\n\n" +
             "常用语法:\n" +
             "• title='关键词' - 标题包含关键词\n" +
             "• country='CN' - 限定国家\n" +
             "• port='80' - 指定端口\n" +
             "• && - 逻辑与\n" +
             "• || - 逻辑或\n\n" +
             "示例:\n" +
             "title='登录' && country='CN'\n" +
             "port='8080' && title='管理'\n" +
             "header='nginx' || header='apache'";
    } else if (toolName.includes('端口扫描') || toolName.includes('Nmap')) {
      return "端口扫描参数格式:\n" +
             "格式: target,ports,threads\n\n" +
             "• target: 目标IP或域名 (必填)\n" +
             "• ports: 端口范围 (可选，默认常用端口)\n" +
             "  - quick: 精简端口 (10个常用端口)\n" +
             "  - web: Web端口 (37个)\n" +
             "  - top100: Top100端口 (97个)\n" +
             "  - top1000: Top1000端口 (约600个)\n" +
             "  - rce: RCE高危端口 (32个)\n" +
             "  - common: 常用端口 (15个)\n" +
             "  - database: 数据库端口 (8个)\n" +
             "  - all: 全端口扫描 (1-65535)\n" +
             "  - 自定义: 如 80,443,8080 或 1-1000\n" +
             "• threads: 并发线程数 (可选，默认300)\n\n" +
             "示例:\n" +
             "192.168.1.1,web,100\n" +
             "example.com,rce,200\n" +
             "10.0.0.1,all,500";
    } else if (toolName.includes('域名解析')) {
      return "域名解析参数格式:\n" +
             "格式: 域名\n\n" +
             "示例:\n" +
             "example.com\n" +
             "baidu.com\n" +
             "google.com";
    } else if (toolName.includes('URL存活') || toolName.includes('URL测活')) {
      return "URL测活参数格式:\n" +
             "url: 目标URL (必需)\n" +
             "timeout: 超时时间秒数 (默认10)\n" +
             "method: 请求方法 (默认GET)\n\n" +
             "示例:\n" +
             "url: https://example.com\n" +
             "timeout: 5\n" +
             "method: GET";
    } else if (toolName.includes('指纹识别')) {
      return "指纹识别参数格式:\n" +
             "格式: 目标URL\n\n" +
             "示例:\n" +
             "https://example.com\n" +
             "http://192.168.1.1\n" +
             "https://test.com:8080";
    } else if (toolName.includes('子域名')) {
      return "子域名收集参数格式:\n" +
             "格式: 主域名\\n方法: 收集方法\n\n" +
             "可用方法:\n" +
             "• dns: DNS爆破 + 多数据源\n" +
             "• search_engine: 搜索引擎发现\n" +
             "• certificate: 证书透明度日志\n" +
             "• threat_intel: 威胁情报平台\n" +
             "• web_crawl: 网页爬取\n" +
             "• all: 全方法综合\n\n" +
             "示例:\n" +
             "example.com\\n方法: all\n" +
             "baidu.com\\n方法: dns\n" +
             "test.com\\n方法: search_engine";
    } else if (toolName.includes('ICP')) {
      return "ICP备案查询参数格式:\n" +
             "支持三种查询类型:\n\n" +
             "• 公司名查询: 西华大学\n" +
             "• 域名查询: example.com\n" +
             "• 备案号查询: 京ICP备12345678号\n\n" +
             "示例:\n" +
             "西华大学\n" +
             "baidu.com\n" +
             "京ICP备11000002号";
    } else if (toolName.includes('智能目标处理器')) {
      return "智能目标处理器参数格式:\n" +
             "格式: 多行目标列表，每行一个目标\n\n" +
             "支持的目标类型:\n" +
             "• 域名: example.com\n" +
             "• IP地址: 192.168.1.1\n" +
             "• URL: https://test.com\n" +
             "• 公司名: 某某公司\n\n" +
             "示例:\n" +
             "example.com\\n192.168.1.1\\nhttps://test.com\\n某某公司";
    } else {
      return tool.parameters || "参数格式: " + (tool.parameters || "无特定格式要求");
    }
  };



  // 将简化参数转换为完整的执行参数
  const withPerformanceDefaults = (tool: Tool, params: Record<string, any>) => {
    const enhanced = { ...(params || {}) };

    if (tool.execution_type === 'internal_api') {
      if (tool.concurrency && tool.concurrency > 0) {
        if (enhanced.concurrency === undefined && enhanced.concurrent === undefined) {
          enhanced.concurrency = tool.concurrency;
        }
        if (enhanced.max_workers === undefined) {
          enhanced.max_workers = tool.concurrency;
        }
      }

      if (tool.timeout && tool.timeout > 0 && enhanced.timeout === undefined) {
        enhanced.timeout = tool.timeout;
      }
    }

    return enhanced;
  };

  const convertSimpleParamsToExecution = (tool: Tool, simpleParams: string) => {
    const toolName = tool.name || '';

    let baseParams: Record<string, any>;

    if (toolName.includes('FOFA') || toolName.includes('Hunter') ||
        toolName.includes('Quark') || toolName.includes('Shodan') ||
        toolName.includes('ZoomEye')) {
      // 搜索引擎：只需要query参数，其他参数从预设中读取
      baseParams = {
        query: simpleParams || "title='登录'"
      };
    } else if (toolName.includes('端口扫描') || toolName.includes('Nmap')) {
      // 端口扫描：解析目标、端口和测活参数
      const lines = (simpleParams || "192.168.1.1").split('\n');
      const params: any = {};

      for (const line of lines) {
        const trimmedLine = line.trim();
        if (trimmedLine.startsWith('ports:')) {
          params.ports = trimmedLine.substring(6).trim();
        } else if (trimmedLine.startsWith('pre_check:')) {
          params.preCheck = trimmedLine.substring(10).trim() === 'true';
        } else if (trimmedLine && !trimmedLine.includes(':')) {
          if (!params.target) {
            params.target = trimmedLine;
          }
        }
      }

      if (!params.target) {
        params.target = "192.168.1.1";
      }

      baseParams = params;
    } else if (toolName.includes('域名解析')) {
      baseParams = {
        domain: simpleParams || "baidu.com"
      };
    } else if (toolName.includes('URL存活') || toolName.includes('URL测活')) {
      // URL测活：只需要URL列表，其他参数从预设中读取
      const defaultUrls = "https://www.baidu.com\nhttps://www.google.com\nhttps://httpstat.us/404";
      baseParams = {
        urls: simpleParams || defaultUrls
      };
    } else if (toolName.includes('指纹识别')) {
      baseParams = {
        url: simpleParams || "https://www.baidu.com"
      };
    } else if (toolName.includes('子域名')) {
      // 子域名收集：只需要域名，其他参数从预设中读取
      baseParams = {
        domain: simpleParams || "baidu.com"
      };
    } else if (toolName.includes('ICP')) {
      // 智能识别查询类型
      const query = simpleParams || "西华大学";
      let queryType = "auto";

      if (query.includes(".")) {
        queryType = "domain"; // 包含点号，可能是域名
      } else if (query.includes("ICP") || query.includes("备")) {
        queryType = "icp_number"; // 包含ICP或备，可能是备案号
      } else {
        queryType = "company"; // 其他情况，默认为公司名
      }

      baseParams = {
        query_value: query,
        query_type: queryType,
        search_mode: "comprehensive"
      };
    } else if (toolName.includes('智能目标处理器')) {
      baseParams = {
        targets: simpleParams || "example.com\n192.168.1.1\nhttps://test.com\n某某公司"
      };
    } else if (toolName.includes('URL资产构造器') || toolName.includes('URL构造')) {
      baseParams = {
        input: simpleParams || "127.0.0.1\nwww.baidu.com\nexample.com"
      };
    } else if (toolName.includes('文件泄露')) {
      // 文件泄露工具：使用 urls 参数
      baseParams = {
        urls: simpleParams || "https://www.example.com"
      };

      // 🔥 从工具的 parameters 字段中读取 exclude_extensions、exclude_status_codes 和 scan_modes
      if (tool.parameters) {
        try {
          const toolParams = typeof tool.parameters === 'string'
            ? JSON.parse(tool.parameters)
            : tool.parameters;

          if (toolParams.exclude_extensions) {
            baseParams.exclude_extensions = toolParams.exclude_extensions;
          }
          if (toolParams.exclude_status_codes) {
            baseParams.exclude_status_codes = toolParams.exclude_status_codes;
          }
          // 🔥 传递扫描模式配置
          if (toolParams.scan_modes && Array.isArray(toolParams.scan_modes)) {
            baseParams.scan_modes = toolParams.scan_modes;
          } else {
            // 默认使用智能字典和备份文件扫描
            baseParams.scan_modes = ['smart_dict', 'backup'];
          }
        } catch (e) {
          void e;
          // 解析失败时使用默认扫描模式
          baseParams.scan_modes = ['smart_dict', 'backup'];
        }
      } else {
        // 参数为空时使用默认扫描模式
        baseParams.scan_modes = ['smart_dict', 'backup'];
      }
    } else {
      // 对于其他工具，尝试JSON解析（向后兼容）
      try {
        baseParams = JSON.parse(simpleParams || '{}');
      } catch (e) {
        baseParams = { input: simpleParams || "default_value" };
      }
    }

    // 🔥 关键修复：从工具配置中读取并传递 file_format 和 extract_column
    // 这些参数对于外部工具的CSV/XLSX文件解析至关重要
    if (tool.output_type === 'file') {
      // 传递文件格式
      if (tool.file_format) {
        baseParams.file_format = tool.file_format;
      }

      // 传递提取列配置
      if (tool.extract_column) {
        baseParams.extract_column = tool.extract_column;
      }

      // 传递输出文件路径
      if (tool.output_file_path) {
        baseParams.output_file_path = tool.output_file_path;
      }
    }

    // 传递正则表达式配置（用于命令行输出解析）
    if (tool.output_type === 'stdout' && tool.extract_regex) {
      baseParams.extract_regex = tool.extract_regex;
    }

    return withPerformanceDefaults(tool, baseParams);
  };

  // 获取工具的完整执行参数格式（用于显示）
  const getExecutionParamsFormat = (tool: Tool) => {
    const simpleDefault = getSimpleDefaultParams(tool);
    const executionParams = convertSimpleParamsToExecution(tool, simpleDefault);
    return JSON.stringify(executionParams, null, 2);
  };

  // 处理外部工具选择（仅当用户主动切换工具时才重置结果）
  const prevExternalToolIdRef = React.useRef<number | null>(externalSelectedTool?.id ?? null);
  const isFirstMountRef = React.useRef(true);
  useEffect(() => {
    if (externalSelectedTool) {
      // 首次挂载时，如果工具ID与恢复的一致，不清空结果
      if (isFirstMountRef.current) {
        isFirstMountRef.current = false;
        prevExternalToolIdRef.current = externalSelectedTool.id;
        setSelectedTool(externalSelectedTool);
        return;
      }
      const isNewTool = prevExternalToolIdRef.current !== externalSelectedTool.id;
      prevExternalToolIdRef.current = externalSelectedTool.id;
      setSelectedTool(externalSelectedTool);
      if (isNewTool) {
        setTestParams(getSimpleDefaultParams(externalSelectedTool));
        setTestResult(null);
      }
    }
  }, [externalSelectedTool]);

  // 测试工具函数
  // 格式化结果数据


  const applyToolTestSuccess = useCallback((result: any, tool?: Tool) => {
    const payload = result?.success !== undefined || result?.output !== undefined || result?.error !== undefined
      ? result
      : (result?.data || result?.result || result || {});
    let stdoutData = '';
    let fileData = '';
    const dataPayload = payload.data || {};

    if (payload.output && typeof payload.output === 'string') {
      stdoutData = payload.output;
    }

    if (dataPayload.data && Array.isArray(dataPayload.data) && dataPayload.data.length > 0) {
      fileData = dataPayload.data
        .map((item: any) => {
          if (item && typeof item === 'object' && 'value' in item) return item.value;
          return typeof item === 'string' ? item : JSON.stringify(item);
        })
        .filter((v: string) => v && v.trim() !== '')
        .join('\n');
    } else if (dataPayload.items && Array.isArray(dataPayload.items) && dataPayload.items.length > 0) {
      fileData = dataPayload.items
        .map((item: any) => item?.value || (typeof item === 'string' ? item : JSON.stringify(item)))
        .filter((v: string) => v && v.trim() !== '')
        .join('\n');
    }

    const resultData: ToolTestResult = {
      success: payload.success !== false,
      message: payload.message || (payload.success ? '工具执行成功' : '工具执行失败'),
      stdoutData: stdoutData || undefined,
      fileData: fileData || undefined,
      error: payload.error || payload.error_msg,
      duration: payload.duration ?? (payload.execution_time ? Math.round(Number(payload.execution_time) * 1000) : 0),
      execution_time: payload.execution_time,
      exitCode: payload.exit_code,
      statusCode: payload.status_code,
      command: payload.command,
      output_truncated: payload.output_truncated,
      output_total_bytes: payload.output_total_bytes,
    };
    persistSessionState('tool_test_result', resultData);
    setTestResult(resultData);
    if (taskManagerIdRef.current) {
      updateTask(taskManagerIdRef.current, {
        status: resultData.success ? TaskStatus.COMPLETED : TaskStatus.FAILED,
        progress: 100,
        metadata: { route: '/tools', summary: resultData.success ? `${tool?.name || '工具'} 执行成功` : undefined },
        error: resultData.success ? undefined : (resultData.error || resultData.message),
      });
      taskManagerIdRef.current = null;
    }
  }, [setTestResult, updateTask]);

  const applyToolTestError = useCallback((error: any) => {
    const errorResult: ToolTestResult = {
      success: false,
      message: '网络请求失败',
      error: error instanceof Error ? error.message : String(error || '未知错误'),
      duration: 0,
    };
    persistSessionState('tool_test_result', errorResult);
    setTestResult(errorResult);
    if (taskManagerIdRef.current) {
      updateTask(taskManagerIdRef.current, {
        status: TaskStatus.FAILED,
        error: errorResult.error,
      });
      taskManagerIdRef.current = null;
    }
  }, [setTestResult, updateTask]);

  useEffect(() => {
    setExternalToolCallbacks(
      (result: any) => applyToolTestSuccess(result, selectedTool || undefined),
      applyToolTestError,
    );
  }, [applyToolTestError, applyToolTestSuccess, selectedTool, setExternalToolCallbacks]);

  const isExternalTool = (tool: Tool) => ['external', 'external_command', 'binary', 'exe'].includes(tool.execution_type);

  const testTool = async (tool: Tool) => {
    setTestResult(null);
    taskManagerIdRef.current = addTask({
      name: `工具测试: ${tool.name}`,
      type: 'tool-test',
      metadata: { route: '/tools' },
    });

    const latestTool = tools.find(t => t.id === tool.id) || tool;
    const parameters = convertSimpleParamsToExecution(latestTool, testParams);

    if (isExternalTool(latestTool)) {
      if (!parameters.command && latestTool.tool_args) {
        parameters.command = latestTool.tool_args;
      }
      parameters.input = parameters.input ?? parameters.target ?? parameters.url ?? parameters.domain ?? testParams;
      parameters.timeout = Math.max(1, Math.min(Number(latestTool.timeout || parameters.timeout || 120), 300));
      parameters.output_limit = 200 * 1024;
      parameters._session_id = `tools_test_${latestTool.id}_${Date.now()}`;
      submitExternalToolTest(
        () => apiService.tools.executeExternalDebugAsync(latestTool, parameters),
        (result: any) => applyToolTestSuccess(result, latestTool),
        applyToolTestError,
      );
      return;
    }

    setTesting(true);
    try {
      const result = await apiService.tools.executeByName(tool.name, parameters);
      applyToolTestSuccess(result, latestTool);
    } catch (error) {
      applyToolTestError(error);
    } finally {
      setTesting(false);
    }
  };

  const enabledTools = tools.filter(tool => tool.enabled);

  return (
    <div className="tool-manager-test-panel">
      <div className="tool-pane-header tool-manager-test-header">
        <div className="tool-pane-title">
          <BugOutlined style={{ color: themeColors.primary }} />
          <span>工具测试调试</span>
        </div>
      </div>

      <div className="tool-pane-body tool-manager-test-scroll">
        {/* 工具选择 */}
        <div className="tool-sidebar-field">
          <div className="tool-sidebar-field-label">
            <Text style={{ fontSize: '12px', color: themeColors.textSecondary }}>选择工具</Text>
          </div>
          <Select
            className="tool-manager-full"
            placeholder="选择要测试的工具"
            size="small"
            value={selectedTool?.id}
            onChange={(toolId) => {
              const tool = tools.find(t => t.id === toolId);
              setSelectedTool(tool || null);
              if (tool) {
                setTestParams(getSimpleDefaultParams(tool));
              } else {
                setTestParams('');
              }
              setTestResult(null);
            }}
            options={enabledTools.map(tool => ({
              value: tool.id,
              label: `${tool.name} (${tool.module})`
            }))}
          />
        </div>

      {/* 参数配置 */}
      {selectedTool && (
        <div className="tool-sidebar-field">
          {/* 端口扫描模式选择器 */}
          {(selectedTool.name.includes('端口扫描') || selectedTool.name.includes('Nmap')) && (
            <div className="tool-manager-port-config">
              <div className="tool-inline-actions tool-manager-port-row">
                <div style={{ flex: 1 }}>
                  <Text style={{ fontSize: '12px', color: themeColors.textSecondary, display: 'block', marginBottom: '4px' }}>扫描模式:</Text>
                  <Select
                    style={{ width: '100%' }}
                    size="small"
                    placeholder="选择端口扫描模式"
                    value={(() => {
                      const portsLine = testParams.split('\n').find(line => line.startsWith('ports:'));
                      if (!portsLine) return undefined;
                      const portsValue = portsLine.substring(6).trim();
                      // 检查是否是预设模式
                      const presetModes = ['quick', 'web', 'top100', 'top1000', 'rce', 'common', 'database', 'all'];
                      if (presetModes.includes(portsValue)) return portsValue;
                      // 否则是自定义端口
                      return 'custom';
                    })()}
                    onChange={(value) => {
                      const currentParams = testParams.split('\n');
                      const targetLine = currentParams.find(line => !line.includes('ports:') && !line.includes('pre_check'));
                      if (value === 'custom') {
                        let customPorts = '80,443,8080';
                        try {
                          const params = JSON.parse(selectedTool.parameters || '{}');
                          if (params.custom_ports) {
                            customPorts = params.custom_ports;
                          }
                        } catch (e) {}
                        setTestParams(targetLine ? `${targetLine}\nports:${customPorts}` : `ports:${customPorts}`);
                      } else {
                        setTestParams(targetLine ? `${targetLine}\nports:${value}` : `ports:${value}`);
                      }
                    }}
                    options={[
                      { value: 'quick', label: '⚡ 精简端口' },
                      { value: 'web', label: '🌐 Web端口' },
                      { value: 'top100', label: '🔝 Top100' },
                      { value: 'top1000', label: '🚀 Top1000' },
                      { value: 'rce', label: '🔥 RCE端口' },
                      { value: 'common', label: '📋 常用端口' },
                      { value: 'database', label: '🗄️ 数据库' },
                      { value: 'all', label: '⚠️ 全端口' },
                      { value: 'custom', label: '✏️ 自定义' },
                    ]}
                  />
                </div>
                <div className="tool-inline-actions tool-manager-toggle-row">
                  <Switch
                    size="small"
                    checkedChildren="测活"
                    unCheckedChildren="测活"
                    defaultChecked={true}
                    onChange={(checked) => {
                      const currentParams = testParams.split('\n').filter(line => !line.includes('pre_check'));
                      if (checked) {
                        currentParams.push('pre_check:true');
                      } else {
                        currentParams.push('pre_check:false');
                      }
                      setTestParams(currentParams.join('\n'));
                    }}
                  />
                  <Tooltip title="先通过Ping+TCP探测检测目标存活性，过滤不存活目标">
                    <QuestionCircleOutlined style={{ color: themeColors.textSecondary, fontSize: '12px' }} />
                  </Tooltip>
                </div>
              </div>

              {/* 自定义端口输入框 */}
              {(() => {
                const portsLine = testParams.split('\n').find(line => line.startsWith('ports:'));
                const portsValue = portsLine ? portsLine.substring(6).trim() : '';
                const presetModes = ['quick', 'web', 'top100', 'top1000', 'rce', 'common', 'database', 'all'];
                const isCustom = portsValue && !presetModes.includes(portsValue);

                if (isCustom) {
                  return (
                    <div className="tool-sidebar-field">
                      <Text style={{ fontSize: '12px', color: themeColors.textSecondary, display: 'block', marginBottom: '4px' }}>自定义端口:</Text>
                      <Input
                        size="small"
                        placeholder="80,443,8080 或 1-1000"
                        value={portsValue}
                        onChange={(e) => {
                          const currentParams = testParams.split('\n').filter(line => !line.startsWith('ports:'));
                          const targetLine = currentParams.find(line => !line.includes('pre_check') && line.trim());
                          const preCheckLine = currentParams.find(line => line.includes('pre_check'));
                          let newParams = targetLine || '';
                          if (e.target.value) {
                            newParams += `\nports:${e.target.value}`;
                          }
                          if (preCheckLine) {
                            newParams += `\n${preCheckLine}`;
                          }
                          setTestParams(newParams.trim());
                        }}
                        style={{ fontFamily: 'Monaco, Consolas, monospace' }}
                      />
                    </div>
                  );
                }
                return null;
              })()}

              <Text className="tool-sidebar-note" style={{ color: themeColors.textSecondary, display: 'block' }}>
                💡 Web端口约40个 | Top100最常用 | 开启测活可过滤不存活目标
              </Text>
            </div>
          )}

          <div className="tool-sidebar-field-label">
            <Text style={{ fontSize: '12px', color: themeColors.textSecondary }}>测试参数:</Text>
            <Button
              size="small"
              type="link"
              onClick={() => setTestParams(getSimpleDefaultParams(selectedTool))}
              className="tool-manager-inline-link"
            >
              自动填写
            </Button>
          </div>
          <Input.TextArea
            rows={4}
            className="tool-manager-textarea"
            style={{
              fontFamily: 'Monaco, Consolas, monospace',
              fontSize: '11px',
              backgroundColor: themeColors.background,
              borderColor: themeColors.border
            }}
            placeholder={getParameterPlaceholder(selectedTool)}
            value={testParams}
            onChange={(e) => setTestParams(e.target.value)}
          />
          <Text className="tool-sidebar-note" style={{ color: themeColors.textSecondary }}>
            💡 输入简化参数即可，系统会自动处理复杂配置
          </Text>
        </div>
      )}

        {/* 执行按钮 */}
        <Button
          type="primary"
          icon={<PlayCircleOutlined />}
          onClick={() => selectedTool && testTool(selectedTool)}
          disabled={!selectedTool || isTesting}
          loading={isTesting}
          className="tool-page-primary-btn tool-manager-run-btn"
        >
          {isTesting ? '执行中...' : '执行测试'}
        </Button>

        {externalTesting && (
          <div className="tool-manager-inline-progress">
            <div className="tool-manager-inline-progress-row">
              <span>{externalStatusMessage || '外部工具后台执行中'}</span>
              <Tag color="processing">{Math.round(externalProgress || 0)}%</Tag>
              <Button size="small" onClick={cancelExternalToolTest}>停止</Button>
            </div>
            <Progress percent={Math.max(0, Math.min(100, Math.round(externalProgress || 0)))} showInfo={false} size="small" />
          </div>
        )}

        {/* 测试结果 */}
        {testResult && (
          <Card
            size="small"
            bordered={false}
            title={
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                <div style={{ display: 'flex', alignItems: 'center' }}>
                  {testResult.success ? (
                    <CheckCircleOutlined style={{ color: 'var(--success)', marginRight: '6px' }} />
                  ) : (
                    <CloseCircleOutlined style={{ color: '#f5222d', marginRight: '6px' }} />
                  )}
                  <Text style={{ fontSize: '12px', fontWeight: 600 }}>运行结果</Text>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '4px' }}>
                  {testResult.duration !== undefined && (
                    <Tag color="blue" style={{ fontSize: '9px', margin: 0, lineHeight: '16px' }}>
                      {testResult.duration}ms
                    </Tag>
                  )}
                </div>
              </div>
            }
            style={{
              marginBottom: '12px',
              background: 'rgba(20, 20, 20, 0.6)',
              border: `1px solid ${themeColors.border}`
            }}
            styles={{
              header: {
                minHeight: '36px',
                padding: '0 12px',
                borderBottom: `1px solid ${themeColors.border}`
              },
              body: { padding: '12px' },
            }}
          >
          <div style={{ fontSize: '11px' }}>
            <div style={{ marginBottom: '8px' }}>
              <Text strong>状态: </Text>
              <Tag color={testResult.success ? 'success' : 'error'}>
                {testResult.success ? '成功' : '失败'}
              </Tag>
            </div>

            <div style={{ marginBottom: '8px' }}>
              <Text strong>消息: </Text>
              <Text>{testResult.message}</Text>
            </div>

            {testResult.command && (
              <div style={{ marginBottom: '8px' }}>
                <Text strong>执行命令: </Text>
                <Text code style={{ fontSize: '10px', wordBreak: 'break-all' }}>{testResult.command}</Text>
              </div>
            )}

            {testResult.error && (
              <div style={{ marginBottom: '8px' }}>
                <Text strong style={{ color: '#f5222d' }}>错误: </Text>
                <Text code style={{ fontSize: '10px', color: '#f5222d' }}>{testResult.error}</Text>
              </div>
            )}

            {testResult.output_truncated && (
              <div className="tool-manager-output-note">
                输出较大，已返回轻量预览{testResult.output_total_bytes ? `（原始约 ${testResult.output_total_bytes} 字节）` : ''}
              </div>
            )}

            {/* 命令行输出区域 */}
            {testResult.stdoutData && (
              <div style={{ marginBottom: '12px' }}>
                <Text strong style={{ color: '#1890ff' }}>💻 命令行输出: </Text>
                <Input.TextArea
                  rows={6}
                  value={testResult.stdoutData}
                  readOnly
                  style={{
                    fontSize: '10px',
                    marginTop: '4px',
                    fontFamily: "'Monaco', 'Consolas', 'Courier New', monospace",
                    backgroundColor: 'var(--card-bg)',
                    color: 'var(--foreground)',
                    border: '1px solid var(--border)',
                  }}
                  placeholder="命令行输出将显示在这里..."
                />
              </div>
            )}

            {/* 文件提取输出区域 */}
            {testResult.fileData && (
              <div>
                <Text strong style={{ color: 'var(--success)' }}>📁 文件提取结果: </Text>
                <Input.TextArea
                  rows={8}
                  value={testResult.fileData}
                  readOnly
                  style={{
                    fontSize: '10px',
                    marginTop: '4px',
                    fontFamily: "'Monaco', 'Consolas', 'Courier New', monospace",
                    backgroundColor: 'var(--card-bg)',
                    color: 'var(--foreground)',
                    border: '1px solid var(--border)',
                  }}
                  placeholder="文件提取数据将显示在这里..."
                />
              </div>
            )}

            {/* 如果两者都没有，显示提示 */}
            {!testResult.stdoutData && !testResult.fileData && !testResult.error && (
              <div style={{
                padding: '20px',
                textAlign: 'center',
                color: '#999',
                fontSize: '12px'
              }}>
                暂无输出数据
              </div>
            )}
          </div>
        </Card>
      )}

      {/* 工具信息 */}
      {selectedTool && (
        <Collapse size="small">
          <Panel
            header={<Text style={{ fontSize: '12px' }}>工具详情</Text>}
            key="1"
          >
            <div style={{ fontSize: '11px' }}>
              <div><Text strong>名称:</Text> {selectedTool.name}</div>
              <div><Text strong>执行类型:</Text> {selectedTool.execution_type}</div>
              <div>
                <Text strong>参数说明:</Text>
                <Input.TextArea
                  rows={3}
                  value={getParameterDescription(selectedTool)}
                  readOnly
                  style={{ fontSize: '11px', marginTop: '4px', backgroundColor: '#f6f8fa' }}
                />
              </div>
            </div>
          </Panel>
        </Collapse>
      )}
      </div>
    </div>
  );
};

export default function SimpleToolsManager() {
  const { message } = App.useApp();
  const [activeKey, setActiveKey] = useSessionState('tools_active_tab', 'domain-discovery');
  const [tools, setTools] = useState<Tool[]>([]);
  const [loading, setLoading] = useState(true);
  const [searchText, setSearchText] = useState('');
  const [modalVisible, setModalVisible] = useState(false);
  const [editingTool, setEditingTool] = useState<Tool | null>(null);
  const [isImportedTool, setIsImportedTool] = useState(false);
  const [form] = Form.useForm();
  const [performanceValues, setPerformanceValues] = useState<{ concurrency?: number; timeout?: number }>({});
  const [formState, setFormState] = useState<{
    executionType?: string;
    module?: string;
    name?: string;
    defaultScanMode?: string;
    outputType?: string;
    fileFormat?: string;
  }>({});
  const themeColors = useThemeColors();
  const cache = useDataCache();

  // 🔧 性能配置组件
  const PerformanceConfigFields = ({ executionType, showFilterField, toolName }: { executionType?: string; showFilterField?: boolean; toolName?: string }) => {
    const isInternal = executionType === 'internal_api';
    const isExternal = executionType === 'external_command';
    const showFilterInput = showFilterField && isInternal;
    const isFileLeakTool = toolName && (toolName.includes('文件泄露') || toolName.includes('file leak'));
    const gridTemplate = isExternal ? '1fr' : (showFilterInput && isFileLeakTool) ? '1fr 1fr 1fr 1fr' : showFilterInput ? '1fr 1fr 1fr' : '1fr 1fr';

    return (
      <div
        style={{
          backgroundColor: isExternal ? 'rgba(255, 193, 7, 0.05)' : 'transparent',
          padding: isExternal ? '12px' : 0,
          borderRadius: isExternal ? '4px' : 0,
          marginBottom: isExternal ? '16px' : '0',
          border: isExternal ? '1px solid rgba(255, 193, 7, 0.3)' : 'none',
        }}
      >
        <div
          style={{
            display: 'grid',
            gridTemplateColumns: gridTemplate,
            columnGap: '16px',
            rowGap: '8px',
            alignItems: 'center',
          }}
        >
          <Form.Item
            key="internal-concurrency"
            name="concurrency"
            label="并发数"
            tooltip="同时执行的任务数量"
            hidden={!isInternal}
          >
            <InputNumber
              placeholder="并发数"
              min={1}
              max={1000}
              controls={false}
              style={{ width: '100%' }}
            />
          </Form.Item>

          <Form.Item
            key="timeout-field"
            name="timeout"
            label={
              isExternal ? (
                <span>
                  总体超时时间(秒)
                  <span
                    style={{
                      fontSize: '11px',
                      fontWeight: 'normal',
                      marginLeft: '8px',
                      color: '#888',
                    }}
                  >
                    (防止程序卡死)
                  </span>
                </span>
              ) : (
                <span>
                  单目标超时时间(秒)
                  <span
                    style={{
                      fontSize: '11px',
                      fontWeight: 'normal',
                      marginLeft: '8px',
                      color: '#888',
                    }}
                  >
                    (内部工具)
                  </span>
                </span>
              )
            }
            tooltip={
              isExternal
                ? '外部工具的总体执行超时时间，超时后将强制终止进程'
                : '内部工具的单目标/单请求超时时间；批量任务会按目标数量与并发自然累计总耗时'
            }
          >
            <InputNumber
              placeholder={isExternal ? '默认86400秒(1天)' : '单目标超时'}
              min={1}
              max={86400}
              controls={false}
              style={{ width: '100%' }}
            />
          </Form.Item>

          {showFilterInput && (
            <Form.Item
              key="exclude-extensions"
              name="exclude_extensions"
              label="过滤文件后缀"
              tooltip="使用逗号或空格分隔，如 .html,.png,.css"
            >
              <Input placeholder={DEFAULT_FILE_FILTER_INPUT} />
            </Form.Item>
          )}

          {showFilterInput && isFileLeakTool && (
            <Form.Item
              key="exclude-status-codes"
              name="exclude_status_codes"
              label="过滤状态码"
              tooltip="使用逗号或空格分隔，如 200,403,500"
            >
              <Input placeholder="例如: 200,403,500" />
            </Form.Item>
          )}

          {isFileLeakTool && (
            <Form.Item
              key="scan-modes"
              name="scan_modes"
              label="扫描模式"
              tooltip="选择文件泄露扫描模式，可多选。智能字典模式使用全部字典文件（1000+敏感文件），备份文件扫描针对备份文件进行暴力破解"
            >
              <Select
                mode="multiple"
                placeholder="选择扫描模式（默认：智能字典+备份文件）"
                style={{ width: '100%' }}
              >
                <Select.Option value="smart_dict">📚 智能字典模式（全部字典）</Select.Option>
                <Select.Option value="backup">� 备份文件扫描（暴力破解）部</Select.Option>
                <Select.Option value="wayback">🌐 Wayback历史路径</Select.Option>
                <Select.Option value="crawler">🕷️ 智能爬虫扫描</Select.Option>
              </Select>
            </Form.Item>
          )}
        </div>

        {isExternal && (
          <div style={{ fontSize: '10px', color: '#ff9800', marginTop: '8px' }}>
            ⚠️ 注意：外部工具通常有自己的并发和超时设置（针对单个目标），此超时为程序总体超时
          </div>
        )}
        {isInternal && (
          <div style={{ fontSize: '10px', color: '#888', marginTop: '8px' }}>
            ℹ️ 内部工具的 timeout 按单目标/单请求生效；总耗时通常取决于目标数量、并发数和内部调度逻辑
          </div>
        )}
      </div>
    );
  };

  const [selectedTestTool, setSelectedTestTool] = useSessionState<Tool | null>('tools_selected_test', null);

  // 处理工具测试选择
  const handleTestTool = (tool: Tool) => {
    setSelectedTestTool(tool);
    message.success(`已选择工具: ${tool.name}`);
  };

  // 加载工具列表
  const loadTools = async () => {
    // 先尝试从缓存加载
    const cachedTools = cache.get<Tool[]>(CACHE_KEYS.TOOLS_LIST);
    if (cachedTools && cachedTools.length > 0) {
      setTools(cachedTools);
      setLoading(false);
      // 后台静默刷新
      loadToolsFromApi(true);
      return;
    }

    await loadToolsFromApi(false);
  };

  const loadToolsFromApi = async (silent: boolean = false) => {
    if (!silent) setLoading(true);
    try {
      const response = await apiService.tools.getAll();
      const toolsData = normalizeToolsResponse(response);

      setTools(toolsData);
      cache.set(CACHE_KEYS.TOOLS_LIST, toolsData, 5 * 60 * 1000);

      if (!silent && toolsData.length === 0) {
        message.info('后端暂无工具数据');
      }
    } catch (error) {
      if (!silent) {
        console.error('❌ 加载工具失败:', error);
        setTools([]);
        message.error('获取工具列表失败');
      }
    } finally {
      if (!silent) setLoading(false);
    }
  };

  useEffect(() => {
    loadTools();
  }, []);

  // 编辑工具
  const handleEditTool = (tool: Tool) => {
    // 🔧 修复：深拷贝工具对象，避免引用问题导致表单被重置
    const toolCopy = JSON.parse(JSON.stringify(tool));
    setEditingTool(toolCopy);

    // 解析参数中的预设参数
    let presetParams: any = {};
    let parsedParams: any = {};
    if (tool.parameters) {
      try {
        const params = JSON.parse(tool.parameters);
        parsedParams = params;
        // 提取所有预设参数
        presetParams = {
          // 通用参数
          timeout: params.timeout,

          // 搜索引擎参数
          page_size: params.page_size,
          size: params.size,
          method: params.method,

          // 指纹识别参数
          scan_mode: params.scan_mode,
          confidence: params.confidence,

          // 端口扫描参数
          scan_type: params.scan_type,
          port_range: params.port_range,
          rate_limit: params.rate_limit,
          default_scan_mode: params.default_scan_mode,  // 端口扫描模式
          custom_ports: params.custom_ports,             // 自定义端口
          pre_check: params.pre_check,                   // 先测活

          // URL测活参数
          batch_size: params.batch_size,

          // 主域名搜集参数
          search_depth: params.search_depth,
          max_results: params.max_results,
          source_engines: params.source_engines,

          // 漏洞扫描参数
          scan_level: params.scan_level,
          poc_categories: params.poc_categories,
          verify_mode: params.verify_mode,

          // 其他工具参数
          output_format: params.output_format,
          max_execution_time: params.max_execution_time,
        };

        // 移除undefined值
        Object.keys(presetParams).forEach(key => {
          if (presetParams[key] === undefined) {
            delete presetParams[key];
          }
        });
      } catch (e) {
        // 如果解析失败，使用空对象
        presetParams = {};
      }
    }

    // 解析 accepted_data_types
    let acceptedDataTypes: string[] = [];
    if (tool.accepted_data_types) {
      try {
        if (typeof tool.accepted_data_types === 'string') {
          acceptedDataTypes = JSON.parse(tool.accepted_data_types);
        } else if (Array.isArray(tool.accepted_data_types)) {
          acceptedDataTypes = tool.accepted_data_types;
        }
      } catch (e) {
        console.warn('解析 accepted_data_types 失败:', e);
        acceptedDataTypes = [];
      }
    }

    setFormState({
      executionType: toolCopy.execution_type,
      module: toolCopy.module,
      name: toolCopy.name,
      defaultScanMode: presetParams.default_scan_mode,
      outputType: toolCopy.output_type,
      fileFormat: toolCopy.file_format,
    });
    setPerformanceValues({
      concurrency: toolCopy.concurrency,
      timeout: toolCopy.timeout,
    });

    form.setFieldsValue({
      name: toolCopy.name,
      module: toolCopy.module,
      description: toolCopy.description,
      command: toolCopy.command,
      path: toolCopy.path,
      parameters: toolCopy.parameters,
      execution_type: toolCopy.execution_type,
      enabled: toolCopy.enabled,
      accepted_data_types: acceptedDataTypes, // 设置数据接收类型
      output_data_types: toolCopy.output_data_types || [], // 设置输出数据类型（数组）
      preset_params: presetParams, // 设置预设参数
      // 外部工具配置 - 新字段
      tool_file_type: toolCopy.tool_file_type || 'exe',
      tool_file_name: toolCopy.tool_file_name,
      tool_args: toolCopy.tool_args,
      output_file_path: toolCopy.output_file_path,
      // 外部工具配置 - 通用
      output_type: toolCopy.output_type || 'stdout',
      file_format: toolCopy.file_format,
      extract_column: toolCopy.extract_column,
      extract_regex: toolCopy.extract_regex,
      // 🔧 修复：直接使用数据库值，不设置默认值（让表单自己处理）
      // 如果数据库中是 0，也应该显示 0，而不是默认值
      concurrency: toolCopy.concurrency,  // 直接使用数据库值
      timeout: toolCopy.timeout,            // 直接使用数据库值
      exclude_extensions: Array.isArray(parsedParams.exclude_extensions)
        ? parsedParams.exclude_extensions.join(',')
        : (parsedParams.exclude_extensions || ''),
      exclude_status_codes: Array.isArray(parsedParams.exclude_status_codes)
        ? parsedParams.exclude_status_codes.join(',')
        : (parsedParams.exclude_status_codes || ''),
      // 🔥 端口扫描配置（从 presetParams 中提取）
      default_scan_mode: presetParams.default_scan_mode,
      custom_ports: presetParams.custom_ports,
      pre_check: presetParams.pre_check !== false, // 默认开启测活
      // 🔥 文件泄露扫描模式配置
      scan_modes: Array.isArray(parsedParams.scan_modes)
        ? parsedParams.scan_modes
        : (parsedParams.scan_modes ? [parsedParams.scan_modes] : ['smart_dict', 'backup']),
      // 🔥 子域名收集主动探测配置
      use_brute: parsedParams.use_brute ?? false,
      use_zone_transfer: parsedParams.use_zone_transfer ?? true,
      use_js_crawl: parsedParams.use_js_crawl ?? true,
      use_permutation: parsedParams.use_permutation ?? true,
      filter_wildcard: parsedParams.filter_wildcard ?? true,
      use_header_mining: parsedParams.use_header_mining ?? true,
      use_search_dorking: parsedParams.use_search_dorking ?? true,
    });
    setModalVisible(true);
  };

  // 删除工具
  const handleDeleteTool = async (id: number) => {
    try {
      if (id === 0) {
        // 示例数据直接删除
        setTools(prev => prev.filter(t => t.id !== id));
        message.success('示例数据已移除');
        return;
      }

      console.log(`🗑️ 开始删除工具，ID: ${id}`);
      const response = await apiService.tools.delete(id);
      console.log('🗑️ 删除API响应:', response);

      // 检查多种可能的响应格式
      const isSuccess = response?.data?.success || response?.success || response?.status === 200;

      if (isSuccess) {
        // 立即更新本地状态，实现动态删除
        setTools(prev => {
          const filtered = prev.filter(t => t.id !== id);
          console.log(`✅ 工具删除成功，ID: ${id}，删除前: ${prev.length}，删除后: ${filtered.length}`);
          return filtered;
        });
        message.success('工具删除成功');
      } else {
        console.error('删除工具失败，服务器响应:', response);
        message.error('删除失败，请检查服务器响应');
      }
    } catch (error) {
      console.error('删除工具失败:', error);
      message.error('删除失败，请检查网络连接');

      // 即使网络错误，也尝试从本地状态中移除（乐观更新）
      setTools(prev => {
        const filtered = prev.filter(t => t.id !== id);
        console.log(`⚠️ 网络错误但仍从本地移除工具，ID: ${id}，删除前: ${prev.length}，删除后: ${filtered.length}`);
        return filtered;
      });
    }
  };

  // 保存工具
  const handleSaveTool = async (values: any) => {
    try {
      // 处理预设参数
      let processedValues = { ...values };

      // 将预设参数合并到parameters字段中
      if (values.preset_params) {
        try {
          // 解析现有参数
          let params: any = {};
          if (values.parameters) {
            try {
              params = JSON.parse(values.parameters);
            } catch (e) {
              // 如果解析失败，创建新的参数对象
            }
          }

          // 合并预设参数
          Object.keys(values.preset_params).forEach(key => {
            const value = values.preset_params[key];
            if (value !== undefined && value !== null && value !== '') {
              params[key] = value;
            }
          });

          // 更新参数格式
          processedValues.parameters = JSON.stringify(params);

          // 移除preset_params字段，因为它不是工具模型的一部分
          delete processedValues.preset_params;
        } catch (e) {
          console.error('处理预设参数失败:', e);
        }
      }

      // 处理端口扫描配置（保存到parameters中）
      if (values.default_scan_mode || values.custom_ports) {
        try {
          let params: any = {};
          if (processedValues.parameters) {
            try {
              params = JSON.parse(processedValues.parameters);
            } catch (e) {
              // 解析失败，创建新对象
            }
          }

          // 保存端口扫描模式
          if (values.default_scan_mode) {
            params.default_scan_mode = values.default_scan_mode;
          }

          // 保存自定义端口
          if (values.custom_ports) {
            params.custom_ports = values.custom_ports;
          }

          processedValues.parameters = JSON.stringify(params);

          // 从顶层移除这些字段
          delete processedValues.default_scan_mode;
          delete processedValues.custom_ports;
        } catch (e) {
          console.error('处理端口扫描配置失败:', e);
        }
      }

      // 🔧 删除threads字段（已废弃，使用concurrency代替）
      delete processedValues.threads;

      if (values.exclude_extensions !== undefined) {
        try {
          let params: any = {};
          if (processedValues.parameters) {
            try {
              params = JSON.parse(processedValues.parameters);
            } catch (e) {
              params = {};
            }
          }
          const normalizedFilter = normalizeFilterInput(values.exclude_extensions);
          if (normalizedFilter.length > 0) {
            params.exclude_extensions = normalizedFilter;
          } else {
            delete params.exclude_extensions;
          }
          processedValues.parameters = JSON.stringify(params);
        } catch (e) {
          console.error('处理过滤后缀失败:', e);
        }
        delete processedValues.exclude_extensions;
      }

      // 处理状态码过滤
      if (values.exclude_status_codes !== undefined) {
        try {
          let params: any = {};
          if (processedValues.parameters) {
            try {
              params = JSON.parse(processedValues.parameters);
            } catch (e) {
              params = {};
            }
          }
          // 解析状态码字符串（逗号分隔）或数组
          let statusCodes: number[] = [];
          if (typeof values.exclude_status_codes === 'string') {
            statusCodes = values.exclude_status_codes
              .split(/[,，\s]+/)
              .map((s: string) => parseInt(s.trim(), 10))
              .filter((code: number) => !isNaN(code) && code > 0 && code < 1000);
          } else if (Array.isArray(values.exclude_status_codes)) {
            statusCodes = values.exclude_status_codes
              .map((code: any) => typeof code === 'number' ? code : parseInt(String(code), 10))
              .filter((code: number) => !isNaN(code) && code > 0 && code < 1000);
          }
          if (statusCodes.length > 0) {
            params.exclude_status_codes = statusCodes;
          } else {
            delete params.exclude_status_codes;
          }
          processedValues.parameters = JSON.stringify(params);
        } catch (e) {
          console.error('处理状态码过滤失败:', e);
        }
        delete processedValues.exclude_status_codes;
      }

      // 🔥 处理文件泄露扫描模式
      if (values.scan_modes !== undefined) {
        console.log('🔧 [handleSaveTool] 处理 scan_modes:', values.scan_modes);
        try {
          let params: any = {};
          if (processedValues.parameters) {
            try {
              params = JSON.parse(processedValues.parameters);
            } catch (e) {
              params = {};
            }
          }
          // scan_modes 是数组格式
          if (Array.isArray(values.scan_modes) && values.scan_modes.length > 0) {
            params.scan_modes = values.scan_modes;
            console.log('🔧 [handleSaveTool] 保存用户选择的 scan_modes:', values.scan_modes);
          } else {
            // 默认使用智能字典和备份文件扫描
            params.scan_modes = ['smart_dict', 'backup'];
            console.log('🔧 [handleSaveTool] 使用默认 scan_modes:', params.scan_modes);
          }
          processedValues.parameters = JSON.stringify(params);
          console.log('🔧 [handleSaveTool] 最终 parameters:', processedValues.parameters);
        } catch (e) {
          console.error('处理扫描模式失败:', e);
        }
        delete processedValues.scan_modes;
      }

      // 🔥 处理子域名收集主动探测配置
      const subdomainKeys = [
        'use_brute',
        'use_zone_transfer',
        'use_js_crawl',
        'use_permutation',
        'filter_wildcard',
        'use_header_mining',
        'use_search_dorking',
      ];
      if (subdomainKeys.some(k => values[k] !== undefined)) {
        try {
          let params: any = {};
          if (processedValues.parameters) {
            try { params = JSON.parse(processedValues.parameters); } catch (e) { params = {}; }
          }
          subdomainKeys.forEach(k => {
            if (values[k] !== undefined) {
              params[k] = !!values[k];
            }
          });
          processedValues.parameters = JSON.stringify(params);
        } catch (e) {
          console.error('处理子域名主动探测配置失败:', e);
        }
        subdomainKeys.forEach(k => delete processedValues[k]);
      }

      const editingToolId = getPositiveToolId(editingTool);

      if (editingToolId) {
        console.log('💾 更新工具，ID:', editingToolId, '数据:', processedValues);
        const response = await apiService.tools.update(editingToolId, processedValues);
        console.log('📡 API响应:', response);

        if (response.data && (response.data.success || response.data.id)) {
          message.success('工具更新成功');
          // 🔧 修复：直接更新本地状态，不重新加载整个列表，避免表单被重置
          setTools(prev => prev.map(t =>
            t.id === editingToolId
              ? { ...t, ...processedValues, updated_at: new Date().toISOString().split('T')[0] }
              : t
          ));
          setModalVisible(false);
          setEditingTool(null);
          form.resetFields();
          setFormState({});
        } else {
          console.error('❌ API返回失败:', response);
          message.error(response.data?.message || '工具更新失败');
          // 不更新本地状态，保持原有数据
        }
      } else {
        if (editingTool) {
          console.warn('⚠️ 导入工具缺少有效数据库ID，改为创建新工具，避免请求 /tools/0:', editingTool);
        }
        const response = await apiService.tools.create(processedValues);
        if (response.data && response.data.success) {
          message.success(editingTool ? '导入工具配置已保存' : '工具创建成功');
          // 🔧 修复：直接添加到本地状态，不重新加载整个列表
          const newTool: Tool = {
            id: response.data.id || response.data.data?.id || Date.now(),
            ...processedValues,
            created_at: new Date().toISOString().split('T')[0],
            updated_at: new Date().toISOString().split('T')[0]
          };
          setTools(prev => [...prev, newTool]);
        } else {
          const newTool: Tool = {
            id: Date.now(),
            ...processedValues,
            created_at: new Date().toISOString().split('T')[0],
            updated_at: new Date().toISOString().split('T')[0]
          };
          setTools(prev => [...prev, newTool]);
          message.success(editingTool ? '导入工具配置已保存' : '工具创建成功');
        }
      }
      // 🔧 修复：如果上面已经关闭了模态框，这里就不需要再关闭了
      if (modalVisible) {
        setModalVisible(false);
        setEditingTool(null);
        form.resetFields();
        setFormState({});
      }
    } catch (error) {
      console.error('保存工具失败:', error);
      message.error('保存失败，请检查网络连接');
    }
  };

  // 外部工具导入相关状态
  const [importModalVisible, setImportModalVisible] = useState(false);
  const [importType, setImportType] = useState<'upload' | 'download'>('upload');
  const [importProgress, setImportProgress] = useState(0);
  const [importedTools, setImportedTools] = useState<any[]>([]);
  const [editAfterImport, setEditAfterImport] = useState<any>(null);
  const [importedFilesList, setImportedFilesList] = useState<string[]>([]);

  // 工具导入处理 - 改为打开模态框
  const handleImportTools = () => {
    setImportModalVisible(true);
    setImportType('upload');
    setImportProgress(0);
    setImportedTools([]);
    setImportedFilesList([]);
  };

  // 处理文件夹上传
  const handleFolderUpload = async (files: FileList) => {
    try {
      setLoading(true);
      setImportProgress(10);

      // 获取文件夹名称（从第一个文件的路径中提取）
      const firstFile = files[0];
      const folderPath = firstFile.webkitRelativePath || firstFile.name;
      const folderName = folderPath.split('/')[0];

      // 提取文件列表（显示相对于工具文件夹的路径）
      const filesList = Array.from(files).map(file => {
        const relativePath = file.webkitRelativePath || file.name;
        // 移除文件夹前缀，只保留相对路径
        return relativePath.substring(folderName.length + 1);
      }).filter(path => path); // 过滤空路径

      setImportedFilesList(filesList);

      const formData = new FormData();

      // 添加所有文件到FormData
      Array.from(files).forEach((file, index) => {
        formData.append('files', file);
        formData.append(`paths[${index}]`, file.webkitRelativePath || file.name);
      });

      setImportProgress(30);

      // 🔥 使用 apiService 替代 fetch - 手动处理 FormData
      const token = localStorage.getItem('token');
      const response = await fetch(`${getApiBaseUrl()}/tools/import-folder`, {
        method: 'POST',
        headers: {
          'Authorization': token ? `Bearer ${token}` : '',
        },
        body: formData,
      });

      setImportProgress(70);

      const result = await response.json();

      if (result.success) {
        setImportProgress(100);
        const toolsWithFolder = (result.data.tools || []).map((tool: any) => ({
          ...tool,
          importedFolder: folderName, // 添加导入的文件夹名称
        }));
        setImportedTools(toolsWithFolder);
        message.success(`成功导入工具文件夹 "${folderName}"，包含 ${toolsWithFolder.length} 个工具`);

        // 如果只导入了一个工具，直接提示编辑
        if (toolsWithFolder.length === 1) {
          setEditAfterImport(toolsWithFolder[0]);
        }

        loadTools(); // 重新加载工具列表
      } else {
        message.error(result.message || '导入失败');
      }
    } catch (error) {
      console.error('文件夹上传失败:', error);
      message.error('文件夹上传失败，请检查网络连接');
    } finally {
      setLoading(false);
    }
  };

  // 处理远程下载
  const handleRemoteDownload = async (url: string) => {
    try {
      setLoading(true);
      setImportProgress(10);

      // 🔥 使用 apiService 替代 fetch - 手动添加认证头
      const token = localStorage.getItem('token');
      const response = await fetch(`${getApiBaseUrl()}/tools/import-remote`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': token ? `Bearer ${token}` : '',
        },
        body: JSON.stringify({ url }),
      });

      setImportProgress(50);

      const result = await response.json();

      if (result.success) {
        setImportProgress(100);
        setImportedTools(result.data.tools || []);
        message.success(`成功从远程下载并导入 ${result.data.tools?.length || 0} 个工具`);

        // 如果只导入了一个工具，直接提示编辑
        if (result.data.tools?.length === 1) {
          setEditAfterImport(result.data.tools[0]);
        }

        loadTools(); // 重新加载工具列表
      } else {
        message.error(result.message || '远程下载失败');
      }
    } catch (error) {
      console.error('远程下载失败:', error);
      message.error('远程下载失败，请检查URL和网络连接');
    } finally {
      setLoading(false);
    }
  };

  // 开始编辑工具
  const handleEditImportedTool = (tool: any) => {
    setEditingTool(tool);
    setIsImportedTool(true);
    setModalVisible(true);
    setImportModalVisible(false);
    let importedParams: any = {};
    if (tool.parameters) {
      try {
        importedParams = JSON.parse(tool.parameters);
      } catch (e) {
        importedParams = {};
      }
    }

    // 导入的工具强制为外部工具类型
    const executionType = 'external_command';

    setFormState({
      executionType: executionType,
      module: tool.module,
      name: tool.name,
      defaultScanMode: (tool.preset_params && tool.preset_params.default_scan_mode) || tool.default_scan_mode,
      outputType: tool.output_type,
      fileFormat: tool.file_format,
    });
    setPerformanceValues({
      concurrency: tool.concurrency,
      timeout: tool.timeout,
    });

    // 预填充表单数据
    form.setFieldsValue({
      name: tool.name,
      description: tool.description,
      module: tool.module,
      execution_type: 'external_command', // 导入工具强制为外部工具
      command: tool.command,
      path: tool.path,
      // 🔧 修复：直接使用数据库值，不设置默认值（让表单自己处理）
      concurrency: tool.concurrency,  // 直接使用数据库值
      timeout: tool.timeout,            // 直接使用数据库值
      output_type: tool.output_type || 'stdout',
      file_format: tool.file_format,
      extract_column: tool.extract_column,
      extract_regex: tool.extract_regex,
      accepted_data_types: tool.accepted_data_types || ['any'],
      exclude_extensions: Array.isArray(importedParams.exclude_extensions)
        ? importedParams.exclude_extensions.join(',')
        : (importedParams.exclude_extensions || ''),
    });
  };




  // 工具表格列定义
  const toolColumns = [
    {
      title: '工具名称',
      dataIndex: 'name',
      key: 'name',
      width: 140,
      ellipsis: true,
    },
    {
      title: '描述',
      dataIndex: 'description',
      key: 'description',
      ellipsis: true,
    },
    {
      title: '模块类型',
      dataIndex: 'module',
      key: 'module',
      width: 120,
      render: (module: string) => (
        <Tag color="blue">{module}</Tag>
      ),
    },
    {
      title: '执行类型',
      dataIndex: 'execution_type',
      key: 'execution_type',
      width: 100,
      render: (type: string) => (
        <Tag color="geekblue">{type || 'unknown'}</Tag>
      ),
    },
    {
      title: '状态',
      dataIndex: 'enabled',
      key: 'enabled',
      width: 80,
      render: (enabled: boolean) => (
        <Tag color={enabled ? 'green' : 'red'}>
          {enabled ? '启用' : '禁用'}
        </Tag>
      ),
    },
    {
      title: '创建时间',
      dataIndex: 'created_at',
      key: 'created_at',
      width: 120,
      render: (dateStr: string) => {
        if (!dateStr || dateStr === '0001-01-01T08:00:00+08:00') return '-';
        return new Date(dateStr).toLocaleDateString();
      },
    },
    {
      title: '操作',
      key: 'action',
      width: 160,
      render: (_: any, record: Tool) => (
        <Space size="small">
          <Button
            type="text"
            size="small"
            icon={<PlayCircleOutlined />}
            onClick={() => handleTestTool(record)}
            title="测试工具"
            style={{ color: '#52c41a' }}
          >
            测试
          </Button>
          <Button
            type="text"
            size="small"
            icon={<EditOutlined />}
            onClick={() => handleEditTool(record)}
            title="编辑"
            style={{ color: themeColors.primary }}
          />
          <Popconfirm
            title="确定删除此工具？"
            onConfirm={() => handleDeleteTool(record.id)}
          >
            <Button
              type="text"
              size="small"
              danger
              icon={<DeleteOutlined />}
              title="删除"
            />
          </Popconfirm>
        </Space>
      ),
    },
  ];

  // 创建工具内容
  const createToolContent = (category: typeof toolCategories[0]) => {
    if (loading) {
      return (
        <div className="tool-empty-state tool-manager-loading-state">
          <div className="tool-manager-count">正在加载工具列表...</div>
        </div>
      );
    }

    // 过滤工具
    const categoryTools = tools.filter(tool => {
      if (!tool || !tool.module) return false;

      // 直接根据模块字段值匹配分类key
      const moduleMatches = tool.module === category.key;

      const searchMatches = !searchText ||
        tool.name.toLowerCase().includes(searchText.toLowerCase()) ||
        tool.description.toLowerCase().includes(searchText.toLowerCase());

      return moduleMatches && searchMatches;
    });

    return (
      <div className="tool-manager-table-view">
        <div className="app-toolbar-row app-toolbar-row-tight tool-manager-toolbar">
          <Search
            placeholder={`搜索${category.label}...`}
            value={searchText}
            onChange={(e) => setSearchText(e.target.value)}
            className="tool-manager-search"
            allowClear
            size="small"
          />
          <Space size="small" className="tool-manager-toolbar-actions">
            <Button
              type="primary"
              icon={<ImportOutlined />}
              onClick={handleImportTools}
              size="small"
              className="tool-page-primary-btn"
            >
              导入工具
            </Button>
            <div className="tool-manager-count">
              找到 {categoryTools.length} 个工具
            </div>
          </Space>
        </div>

        <div className="tool-manager-table-shell">
          <Table
            className="yokan-flex-table full-height-table tool-management-table"
            columns={toolColumns}
            dataSource={categoryTools}
            rowKey="id"
            size="small"
            pagination={{
              defaultPageSize: 15,
              showSizeChanger: true,
              showQuickJumper: true,
              size: 'small',
              showTotal: (total) => `共 ${total} 条`,
            }}
           
            style={{ height: '100%', backgroundColor: 'transparent' }}
          />
        </div>
      </div>
    );
  };

  const tabItems = toolCategories.map((category) => ({
    key: category.key,
    label: (
      <span>
        {category.icon}
        {category.label}
      </span>
    ),
    children: createToolContent(category),
  }));

  const currentOutputTypes = form.getFieldValue('output_data_types');
  const isFileLeakTool =
    (formState.name && formState.name.includes('文件泄露')) ||
    (editingTool?.name && editingTool.name.includes('文件泄露')) ||
    (Array.isArray(currentOutputTypes) && currentOutputTypes.includes('file_leak_result'));

  return (
    <>
      <div className="tool-management-shell">
        {/* 左侧工具测试区域 */}
        <div className="tool-pane tool-management-side">
          <ToolTestPanel tools={tools} externalSelectedTool={selectedTestTool} />
        </div>

        {/* 右侧工具管理区域 */}
        <div className="tool-pane tool-management-main">
          <Tabs
            className="tool-management-tabs full-height-tabs app-full-tabs"
            activeKey={activeKey}
            onChange={setActiveKey}
            items={tabItems}
            size="small"
            style={{ height: '100%', display: 'flex', flexDirection: 'column' }}
            tabBarStyle={{
              marginBottom: '12px',
              borderBottom: `1px solid ${themeColors.border}`,
              flexShrink: 0
            }}
          />
        </div>
      </div>

      {/* 新建/编辑工具模态框 */}
      <Modal
        title={isPersistedTool(editingTool) ? '编辑工具' : editingTool ? '保存导入工具' : '新建工具'}
        open={modalVisible}
        onCancel={() => {
          setModalVisible(false);
          setEditingTool(null);
          setIsImportedTool(false);
          form.resetFields();
          setFormState({});
          setPerformanceValues({});
        }}
        footer={null}
        width={1000} // 增加宽度以适应更多配置项
        forceRender
      >
        <Form
          form={form}
          layout="vertical"
          onFinish={handleSaveTool}
          preserve={true}
        >
          {/* 基本信息 - 一行三列 */}
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: '16px' }}>
            <Form.Item
              key="name-field"
              name="name"
              label="工具名称"
              rules={[{ required: true, message: '请输入工具名称' }]}
            >
              <Input
                placeholder="输入工具名称"
                onChange={(e) => setFormState((prev) => ({ ...prev, name: e.target.value }))}
              />
            </Form.Item>

            <Form.Item
              key="module-field"
              name="module"
              label="工具模块"
              rules={[{ required: true, message: '请选择工具模块' }]}
            >
              <Select
                placeholder="选择工具分类"
                onChange={(value) => setFormState((prev) => ({ ...prev, module: value }))}
              >
                <Select.Option value="domain-discovery">主域名收集</Select.Option>
                <Select.Option value="subdomain">子域名IP收集</Select.Option>
                <Select.Option value="port-scan">端口扫描</Select.Option>
                <Select.Option value="url-alive">URL测活</Select.Option>
                <Select.Option value="fingerprint">指纹识别</Select.Option>
                <Select.Option value="vulnerability">漏洞扫描</Select.Option>
                <Select.Option value="other">其他工具</Select.Option>
              </Select>
            </Form.Item>

            <Form.Item
              key="execution-type-field"
              name="execution_type"
              label="工具类型"
            >
              <Select
                disabled={isImportedTool}
                onChange={(value) => setFormState((prev) => ({ ...prev, executionType: value }))}
              >
                <Select.Option value="internal_api">内部API</Select.Option>
                <Select.Option value="external_command">外部工具</Select.Option>
              </Select>
            </Form.Item>
          </div>


          {/* 性能配置 - 根据工具类型动态显示 */}
          <PerformanceConfigFields
            executionType={formState.executionType}
            showFilterField={isFileLeakTool}
            toolName={formState.name || editingTool?.name}
          />

          {/* 端口扫描专用配置 */}
          {(formState.module === 'port-scan' || (formState.name && (formState.name.includes('端口扫描') || formState.name.includes('Nmap')))) && (
            <div style={{
              backgroundColor: 'rgba(24, 144, 255, 0.05)',
              padding: '16px',
              borderRadius: '4px',
              marginBottom: '16px',
              border: '1px solid rgba(24, 144, 255, 0.2)'
            }}>
              <div style={{ marginBottom: '12px', fontWeight: 600, color: '#1890ff' }}>
                🔍 端口扫描配置
              </div>

              {/* 先测活选项 */}
              <Form.Item
                key="pre_check-port"
                name="pre_check"
                label="先测活再扫描"
                tooltip="先通过TCP探测(80,443,22,3389)检测目标是否存活，过滤掉不存活的目标，可大幅减少无效扫描"
                valuePropName="checked"
              >
                <Switch
                  checkedChildren="开启"
                  unCheckedChildren="关闭"
                  onChange={(checked) => setFormState((prev) => ({ ...prev, preCheck: checked }))}
                />
              </Form.Item>

              <Form.Item
                key="default_scan_mode-4"
                name="default_scan_mode"
                label="默认扫描模式"
                tooltip="选择默认的端口扫描模式，用户也可以在执行时自定义"
                initialValue="top1000"
              >
                <Select
                  placeholder="选择默认扫描模式"
                  style={{ width: '100%' }}
                  value={formState.defaultScanMode || 'top1000'}
                  onChange={(value) => setFormState((prev) => ({ ...prev, defaultScanMode: value }))}
                >
                  <Select.Option value="quick">⚡ 精简端口 (10个常用)</Select.Option>
                  <Select.Option value="web">🌐 Web端口 (37个)</Select.Option>
                  <Select.Option value="top100">🔝 Top100 (97个)</Select.Option>
                  <Select.Option value="top1000">🚀 Top1000 (约600个)</Select.Option>
                  <Select.Option value="rce">🔥 RCE端口 (32个高危)</Select.Option>
                  <Select.Option value="common">📋 常用端口 (15个)</Select.Option>
                  <Select.Option value="database">🗄️ 数据库端口 (8个)</Select.Option>
                  <Select.Option value="all">⚠️ 全端口 (1-65535)</Select.Option>
                  <Select.Option value="custom">✏️ 自定义端口</Select.Option>
                </Select>
              </Form.Item>

              {formState.defaultScanMode === 'custom' && (
                <Form.Item
                  key="custom_ports-5"
                  name="custom_ports"
                  label="自定义端口"
                  tooltip="输入要扫描的端口，支持单个端口、范围、组合"
                  rules={[
                    { required: true, message: '请输入端口' },
                    {
                      pattern: /^[\d,\-\s]+$/,
                      message: '只能包含数字、逗号、连字符和空格'
                    }
                  ]}
                >
                  <Input
                    placeholder="例如: 80,443,8000-9000,3306"
                    style={{ fontFamily: 'Monaco, Consolas, monospace' }}
                  />
                </Form.Item>
              )}

              <div style={{ fontSize: '11px', color: '#666', marginTop: '8px' }}>
                💡 开启"先测活"可过滤不存活目标，减少无效扫描
              </div>
            </div>
          )}

          {/* 子域名收集主动探测配置 */}
          {(formState.module === 'subdomain-query' || (formState.name && formState.name.includes('子域名'))) && (
            <div style={{
              backgroundColor: 'rgba(82, 196, 26, 0.05)',
              padding: '16px',
              borderRadius: '4px',
              marginBottom: '16px',
              border: '1px solid rgba(82, 196, 26, 0.2)'
            }}>
              <div style={{ marginBottom: '12px', fontWeight: 600, color: '#52c41a' }}>
                ⚡ 主动探测配置
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: '8px 16px' }}>
                {[
                { name: 'use_brute', label: 'DNS字典爆破', tip: '高并发字典+泛解析对抗' },
                { name: 'use_zone_transfer', label: 'DNS区域传送', tip: 'AXFR漏洞+NSEC遍历' },
                { name: 'use_js_crawl', label: 'JS/Header爬取', tip: '提取JS和CSP中的子域名' },
                { name: 'use_permutation', label: '排列变异', tip: '基于已知子域名生成变体' },
                { name: 'use_header_mining', label: '响应头挖掘', tip: '从CSP、Alt-Svc、Link等响应头继续提取' },
                { name: 'use_search_dorking', label: '搜索引擎Dork', tip: 'Bing/百度补充发现长尾子域名' },
                { name: 'filter_wildcard', label: '泛解析过滤', tip: '自动检测并过滤泛解析IP' },
              ].map(item => (
                  <Form.Item
                    key={`subdomain-${item.name}`}
                    name={item.name}
                    label={item.label}
                    tooltip={item.tip}
                    valuePropName="checked"
                    style={{ marginBottom: 0 }}
                  >
                    <Switch checkedChildren="开启" unCheckedChildren="关闭" />
                  </Form.Item>
                ))}
              </div>
              <div style={{ fontSize: '11px', color: '#666', marginTop: '8px' }}>
                💡 开启更多探测方式可发现更多子域名，但会增加扫描时间
              </div>
            </div>
          )}

          {/* 外部工具配置 */}
          {formState.executionType === 'external_command' && (
            <>
              <div style={{ display: 'flex', gap: '12px', marginBottom: '16px' }}>
                <div style={{ flex: '0 0 20%' }}>
                  <Form.Item
                    key="tool_file_type-6"
                    name="tool_file_type"
                    label="工具类型"
                    rules={[{ required: true, message: '请选择工具类型' }]}
                    style={{ marginBottom: 0 }}
                  >
                    <Select>
                      <Select.Option value="exe">Windows EXE</Select.Option>
                      <Select.Option value="binary">Linux二进制</Select.Option>
                      <Select.Option value="python3">Python3</Select.Option>
                      <Select.Option value="java">Java (JAR)</Select.Option>
                      <Select.Option value="java8">Java8 (JAR)</Select.Option>
                    </Select>
                  </Form.Item>
                </div>

                <div style={{ flex: '0 0 30%' }}>
                  <Form.Item
                    key="tool_file_name-7"
                    name="tool_file_name"
                    label="工具文件名"
                    rules={[{ required: true, message: '请输入工具文件名' }]}
                    tooltip="工具可执行文件的文件名（如subfinder.exe, script.py, tool.jar）"
                    style={{ marginBottom: 0 }}
                  >
                    <Input placeholder="subfinder.exe" />
                  </Form.Item>
                </div>

                <div style={{ flex: '1' }}>
                  <Form.Item
                    key="tool_args-8"
                    name="tool_args"
                    label={
                      <span>
                        工具参数
                        <span style={{ fontSize: '11px', fontWeight: 'normal', marginLeft: '8px', color: '#888' }}>
                          (支持占位符)
                        </span>
                      </span>
                    }
                    tooltip={
                      <div>
                        <div style={{ marginBottom: '8px', fontWeight: 'bold' }}>支持的占位符：</div>
                        <div>• {'{'}value{'}'} - 单个值或逗号分隔列表</div>
                        <div>• {'{'}input_file{'}'} - 批量数据文件路径(推荐)</div>
                      </div>
                    }
                    style={{ marginBottom: 0 }}
                  >
                    <Input placeholder="-dL {input_file} -all -silent" />
                  </Form.Item>
                </div>
              </div>


              <Form.Item
                key="output_type-9"
                name="output_type"
                label="输出处理方式"
                tooltip="选择工具输出结果的处理方式"
              >
                <Select onChange={(value) => setFormState((prev) => ({ ...prev, outputType: value, fileFormat: value === 'file' ? prev.fileFormat : undefined }))}>
                  <Select.Option value="stdout">命令行输出</Select.Option>
                  <Select.Option value="file">文件输出</Select.Option>
                </Select>
              </Form.Item>

              {formState.outputType === 'file' && (
                <div style={{ display: 'flex', gap: '12px' }}>
                  <div style={{ flex: '0 0 33%' }}>
                    <Form.Item
                      key="file_format-10"
                      name="file_format"
                      label="文件格式"
                      tooltip="指定输出文件的格式"
                      rules={[{ required: true, message: '请选择文件格式' }]}
                    >
                      <Select
                        placeholder="选择格式"
                        onChange={(value) => setFormState((prev) => ({ ...prev, fileFormat: value }))}
                      >
                        <Select.Option value="csv">CSV</Select.Option>
                        <Select.Option value="xlsx">Excel</Select.Option>
                        <Select.Option value="json">JSON</Select.Option>
                        <Select.Option value="txt">TXT</Select.Option>
                      </Select>
                    </Form.Item>
                  </div>

                  <div style={{ flex: '1' }}>
                    <Form.Item
                      key="output_file_path-11"
                      name="output_file_path"
                      label={
                        <span>
                          输出文件路径
                          <span style={{ fontSize: '11px', fontWeight: 'normal', marginLeft: '8px', color: '#888' }}>
                            (支持占位符)
                          </span>
                        </span>
                      }
                      tooltip={
                        <div>
                          <div style={{ marginBottom: '8px', fontWeight: 'bold' }}>输出文件路径配置：</div>
                          <div>• 相对路径：output.json 或 results/scan.csv</div>
                          <div>• 支持占位符：{'{'}value{'}'}, {'{'}input_file{'}'}</div>
                          <div>• 示例：output_{'{'}value{'}'}.csv</div>
                        </div>
                      }
                      rules={[{ required: true, message: '请输入输出文件路径' }]}
                    >
                      <Input placeholder="output.json 或 output_{value}.csv" />
                    </Form.Item>
                  </div>
                </div>
              )}

              {formState.outputType === 'file' && (formState.fileFormat === 'csv' || formState.fileFormat === 'xlsx') && (
                <Form.Item
                  key="extract_column-12"
                  name="extract_column"
                  label="提取列"
                  tooltip="指定要提取的列名或列索引（从1开始）"
                >
                  <Input placeholder="例如: url 或 3" />
                </Form.Item>
              )}

              {formState.outputType === 'stdout' && (
                <Form.Item
                  key="extract_regex-13"
                  name="extract_regex"
                  label="提取正则表达式"
                  tooltip="用于从命令行输出中提取关键信息的正则表达式"
                >
                  <Input placeholder="例如: (\d+\.\d+\.\d+\.\d+)" />
                </Form.Item>
              )}
            </>
          )}

          {/* 数据类型配置 - 左右分栏：接受类型(50%) + 输出类型(50%) */}
          <div style={{ display: 'flex', gap: '16px' }}>
            <Form.Item
              key="accepted_data_types-14"
              name="accepted_data_types"
              label="接受的数据类型"
              tooltip="配置此工具能够处理的输入数据类型"
              style={{ flex: 1, marginBottom: 0 }}
            >
              <Select
                mode="multiple"
                placeholder="选择接受类型"
                allowClear
                maxTagCount="responsive"
                maxTagTextLength={8}
                style={{ width: '100%' }}
                optionLabelProp="label"
              >
                <Select.Option value="ip" label="IP">🌐 IP地址</Select.Option>
                <Select.Option value="domain" label="域名">🏠 域名</Select.Option>
                <Select.Option value="url" label="URL">🔗 URL</Select.Option>
                <Select.Option value="organization" label="组织">🏢 组织名</Select.Option>
                <Select.Option value="port_scan_result" label="端口扫描">🔍 端口扫描结果</Select.Option>
                <Select.Option value="subdomain_result" label="子域名">🌳 子域名收集结果</Select.Option>
                <Select.Option value="alive_url" label="URL测活">✅ URL测活结果</Select.Option>
                <Select.Option value="fingerprint_result" label="指纹识别">👆 指纹识别结果</Select.Option>
                <Select.Option value="vulnerability_result" label="漏洞扫描">🚨 漏洞扫描结果</Select.Option>
                <Select.Option value="any" label="任意">⭐ 任意类型</Select.Option>
              </Select>
            </Form.Item>

            <Form.Item
              key="output_data_types-15"
              name="output_data_types"
              label="输出数据类型"
              tooltip="配置此工具输出的数据类型（可多选）"
              style={{ flex: 1, marginBottom: 0 }}
            >
              <Select
                mode="multiple"
                placeholder="选择输出类型"
                allowClear
                maxTagCount="responsive"
                maxTagTextLength={8}
                showSearch
                optionLabelProp="label"
                style={{ width: '100%' }}
              >
                <Select.Option value="domain" label="域名">🏠 域名</Select.Option>
                <Select.Option value="subdomain_result" label="子域名">🌳 子域名</Select.Option>
                <Select.Option value="ip" label="IP">🌐 IP地址</Select.Option>
                <Select.Option value="port_scan_result" label="端口扫描">🔍 端口扫描结果</Select.Option>
                <Select.Option value="url" label="URL">🔗 URL</Select.Option>
                <Select.Option value="url_derived" label="URL衍生">🔀 URL衍生结果</Select.Option>
                <Select.Option value="alive_url" label="URL测活">✅ URL测活结果</Select.Option>
                <Select.Option value="fingerprint_result" label="指纹识别">👆 指纹识别结果</Select.Option>
                <Select.Option value="vulnerability_result" label="漏洞扫描">🚨 漏洞扫描结果</Select.Option>
                <Select.Option value="file_leak_result" label="文件泄露结果">🗂️ 文件泄露结果</Select.Option>
                <Select.Option value="organization" label="组织信息">🏢 组织信息</Select.Option>
                <Select.Option value="processed_target" label="处理目标">🎯 处理目标</Select.Option>
              </Select>
            </Form.Item>
          </div>

            <Form.Item key="item16-16">
              <Space>
                <Button type="primary" htmlType="submit" loading={loading}>
                  {isPersistedTool(editingTool) ? '更新' : editingTool ? '保存' : '创建'}
                </Button>
                <Button onClick={() => {
                  setModalVisible(false);
                  setEditingTool(null);
                  form.resetFields();
                  setPerformanceValues({});
                  setFormState({});
                }}>
                  取消
                </Button>
              </Space>
          </Form.Item>
        </Form>
      </Modal>

      {/* 外部工具导入模态框 */}
      <Modal
        title="导入外部工具"
        open={importModalVisible}
        onCancel={() => {
          setImportModalVisible(false);
          setImportProgress(0);
          setImportedTools([]);
          setEditAfterImport(null);
          setImportedFilesList([]);
        }}
        footer={null}
        width={700}
      >
        <div>
          {/* 导入方式选择 */}
          <div style={{ marginBottom: '20px' }}>
            <Space size="middle">
              <Button
                type={importType === 'upload' ? 'primary' : 'default'}
                onClick={() => setImportType('upload')}
                style={importType === 'upload' ? {
                  background: '#22c55e',
                  borderColor: '#22c55e',
                  fontWeight: 500
                } : {
                  background: 'rgba(0, 0, 0, 0.2)',
                  borderColor: 'rgba(34, 197, 94, 0.3)',
                  color: '#9ca3af'
                }}
              >
                📁 文件夹上传
              </Button>
              <Button
                type={importType === 'download' ? 'primary' : 'default'}
                onClick={() => setImportType('download')}
                style={importType === 'download' ? {
                  background: '#22c55e',
                  borderColor: '#22c55e',
                  fontWeight: 500
                } : {
                  background: 'rgba(0, 0, 0, 0.2)',
                  borderColor: 'rgba(34, 197, 94, 0.3)',
                  color: '#9ca3af'
                }}
              >
                🌐 远程下载
              </Button>
            </Space>
          </div>

          {importType === 'upload' ? (
            /* 文件夹上传区域 */
            <div>
              <div
                style={{
                  border: '2px dashed rgba(34, 197, 94, 0.3)',
                  borderRadius: '12px',
                  padding: '40px',
                  textAlign: 'center',
                  background: 'rgba(34, 197, 94, 0.05)',
                  marginBottom: '20px',
                  transition: 'all 0.3s ease',
                  cursor: 'pointer'
                }}
                onDrop={(e) => {
                  e.preventDefault();
                  const files = e.dataTransfer.files;
                  if (files.length > 0) {
                    handleFolderUpload(files);
                  }
                }}
                onDragOver={(e) => {
                  e.preventDefault();
                  (e.currentTarget as HTMLDivElement).style.borderColor = 'rgba(34, 197, 94, 0.6)';
                  (e.currentTarget as HTMLDivElement).style.background = 'rgba(34, 197, 94, 0.1)';
                }}
                onDragLeave={(e) => {
                  (e.currentTarget as HTMLDivElement).style.borderColor = 'rgba(34, 197, 94, 0.3)';
                  (e.currentTarget as HTMLDivElement).style.background = 'rgba(34, 197, 94, 0.05)';
                }}
                onDragEnter={(e) => e.preventDefault()}
              >
                <div style={{ fontSize: '48px', color: '#22c55e', marginBottom: '16px' }}>
                  📁
                </div>
                <div style={{ fontSize: '16px', marginBottom: '8px', color: '#e5e7eb', fontWeight: 500 }}>
                  拖拽工具文件夹到这里
                </div>
                <div style={{ fontSize: '14px', color: '#9ca3af', marginBottom: '16px' }}>
                  或者点击下方按钮选择文件夹
                </div>
                <Button
                  type="primary"
                  style={{
                    background: '#22c55e',
                    borderColor: '#22c55e',
                    fontWeight: 500
                  }}
                  onClick={() => {
                    const input = document.createElement('input');
                    input.type = 'file';
                    input.webkitdirectory = true;
                    input.multiple = true;
                    input.onchange = (e) => {
                      const files = (e.target as HTMLInputElement).files;
                      if (files && files.length > 0) {
                        handleFolderUpload(files);
                      }
                    };
                    input.click();
                  }}
                >
                  选择工具文件夹
                </Button>
              </div>
              <div style={{ fontSize: '12px', color: '#9ca3af', lineHeight: '1.8' }}>
                <div>• 每个工具应该在独立的文件夹中</div>
                <div>• 工具文件夹会被保存到后端 tools/ 目录下</div>
                <div>• 支持的文件类型：可执行文件、脚本文件、配置文件等</div>
              </div>
            </div>
          ) : (
            /* 远程下载区域 */
            <div>
              <Form layout="vertical" onFinish={(values) => handleRemoteDownload(values.url)}>
                <Form.Item
                  key="url-17"
                  name="url"
                  label={<span style={{ color: '#e5e7eb', fontWeight: 500 }}>远程工具下载地址</span>}
                  rules={[
                    { required: true, message: '请输入下载地址' },
                    { type: 'url', message: '请输入有效的URL地址' }
                  ]}
                >
                  <Input
                    placeholder="例如: https://github.com/user/tool/archive/refs/heads/main.zip"
                    size="large"
                    style={{
                      background: 'rgba(0, 0, 0, 0.2)',
                      borderColor: 'rgba(34, 197, 94, 0.3)',
                      color: '#e5e7eb'
                    }}
                  />
                </Form.Item>
                <Form.Item key="item18-18">
                  <Button
                    type="primary"
                    htmlType="submit"
                    loading={loading}
                    size="large"
                    style={{
                      background: '#22c55e',
                      borderColor: '#22c55e',
                      fontWeight: 500,
                      width: '100%'
                    }}
                  >
                    开始下载并导入
                  </Button>
                </Form.Item>
              </Form>
              <div style={{ fontSize: '12px', color: '#9ca3af', lineHeight: '1.8' }}>
                <div>• 支持下载 ZIP、TAR.GZ 等压缩包</div>
                <div>• 工具会被自动解压到后端 tools/ 目录下</div>
                <div>• 支持从 GitHub、GitLab 等代码仓库下载</div>
              </div>
            </div>
          )}

          {/* 导入进度 */}
          {importProgress > 0 && (
            <div style={{ marginTop: '20px' }}>
              <div style={{ marginBottom: '8px', fontWeight: 600, color: '#e5e7eb' }}>导入进度</div>
              <Progress
                percent={importProgress}
                status={importProgress === 100 ? 'success' : 'active'}
                strokeColor={{
                  '0%': '#22c55e',
                  '100%': '#10b981',
                }}
              />
            </div>
          )}

          {/* 导入结果 */}
          {importedTools.length > 0 && (
            <div style={{ marginTop: '20px' }}>
              <div style={{
                marginBottom: '12px',
                fontWeight: 600,
                color: '#e5e7eb',
                display: 'flex',
                alignItems: 'center',
                gap: '8px'
              }}>
                <span style={{ fontSize: '18px' }}>✅</span>
                <span>导入成功 ({importedTools.length} 个工具)</span>
              </div>
              {importedTools[0]?.importedFolder && (
                <div style={{
                  background: 'rgba(34, 197, 94, 0.1)',
                  border: '1px solid rgba(34, 197, 94, 0.3)',
                  borderRadius: '8px',
                  padding: '12px 16px',
                  marginBottom: '12px',
                  color: '#9ca3af',
                  fontSize: '13px'
                }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '8px' }}>
                    <span style={{ fontSize: '16px' }}>📂</span>
                    <span>导入目录: <span style={{ color: '#22c55e', fontWeight: 500 }}>{importedTools[0].importedFolder}</span></span>
                  </div>

                  {/* 文件列表预览 */}
                  {importedFilesList.length > 0 && (
                    <div style={{
                      marginTop: '8px',
                      paddingTop: '8px',
                      borderTop: '1px solid rgba(34, 197, 94, 0.2)'
                    }}>
                      <div style={{
                        fontSize: '12px',
                        color: '#9ca3af',
                        marginBottom: '6px',
                        display: 'flex',
                        alignItems: 'center',
                        gap: '4px'
                      }}>
                        <span>📄</span>
                        <span>包含 {importedFilesList.length} 个文件:</span>
                      </div>
                      <div style={{
                        maxHeight: '120px',
                        overflow: 'auto',
                        background: 'rgba(0, 0, 0, 0.3)',
                        borderRadius: '4px',
                        padding: '8px',
                        fontSize: '11px',
                        fontFamily: 'monospace'
                      }}>
                        {importedFilesList.map((file, idx) => (
                          <div
                            key={idx}
                            style={{
                              color: '#6b7280',
                              padding: '2px 0',
                              whiteSpace: 'nowrap',
                              overflow: 'hidden',
                              textOverflow: 'ellipsis'
                            }}
                          >
                            {file}
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}
              <div style={{
                maxHeight: '300px',
                overflow: 'auto',
                borderRadius: '8px'
              }}>
                {importedTools.map((tool, index) => (
                  <div
                    key={index}
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      padding: '12px 16px',
                      border: '1px solid rgba(34, 197, 94, 0.2)',
                      borderRadius: '8px',
                      marginBottom: '8px',
                      background: 'rgba(0, 0, 0, 0.2)',
                      transition: 'all 0.2s ease'
                    }}
                    onMouseEnter={(e) => {
                      e.currentTarget.style.background = 'rgba(34, 197, 94, 0.1)';
                      e.currentTarget.style.borderColor = 'rgba(34, 197, 94, 0.4)';
                    }}
                    onMouseLeave={(e) => {
                      e.currentTarget.style.background = 'rgba(0, 0, 0, 0.2)';
                      e.currentTarget.style.borderColor = 'rgba(34, 197, 94, 0.2)';
                    }}
                  >
                    <div style={{ flex: 1 }}>
                      <div style={{
                        fontWeight: 600,
                        color: '#e5e7eb',
                        marginBottom: '4px'
                      }}>
                        {tool.name}
                      </div>
                      <div style={{ fontSize: '12px', color: '#9ca3af' }}>
                        {tool.description || '暂无描述'}
                      </div>
                      {tool.path && (
                        <div style={{
                          fontSize: '11px',
                          color: '#6b7280',
                          marginTop: '4px',
                          fontFamily: 'monospace'
                        }}>
                          路径: {tool.path}
                        </div>
                      )}
                    </div>
                    <Button
                      size="small"
                      type="primary"
                      style={{
                        background: '#22c55e',
                        borderColor: '#22c55e',
                        fontWeight: 500
                      }}
                      onClick={() => handleEditImportedTool(tool)}
                    >
                      编辑配置
                    </Button>
                  </div>
                ))}
              </div>
              <div style={{ marginTop: '16px', textAlign: 'center' }}>
                <Button
                  type="primary"
                  size="large"
                  style={{
                    background: '#22c55e',
                    borderColor: '#22c55e',
                    fontWeight: 500
                  }}
                  onClick={() => {
                    setImportModalVisible(false);
                    setImportProgress(0);
                    setImportedTools([]);
                    setImportedFilesList([]);
                    // 延迟刷新确保界面更新
                    setTimeout(() => {
                      loadTools();
                    }, 300);
                  }}
                >
                  完成导入
                </Button>
              </div>
            </div>
          )}

          {/* 单个工具导入后的编辑提示 */}
          {editAfterImport && (
            <div style={{
              marginTop: '20px',
              padding: '16px',
              background: 'rgba(34, 197, 94, 0.1)',
              border: '1px solid rgba(34, 197, 94, 0.3)',
              borderRadius: '8px'
            }}>
              <div style={{ marginBottom: '12px', color: '#22c55e', fontWeight: 600 }}>
                ✅ 工具导入成功！
              </div>
              <div style={{ marginBottom: '12px', color: '#e5e7eb' }}>
                工具 "<span style={{ color: '#22c55e', fontWeight: 500 }}>{editAfterImport.name}</span>" 已成功导入，是否需要编辑配置？
              </div>
              <Space>
                <Button
                  type="primary"
                  size="small"
                  style={{
                    background: '#22c55e',
                    borderColor: '#22c55e',
                    fontWeight: 500
                  }}
                  onClick={() => handleEditImportedTool(editAfterImport)}
                >
                  编辑配置
                </Button>
                <Button
                  size="small"
                  style={{
                    background: 'rgba(0, 0, 0, 0.2)',
                    borderColor: 'rgba(34, 197, 94, 0.3)',
                    color: '#9ca3af'
                  }}
                  onClick={() => {
                    setEditAfterImport(null);
                    setImportModalVisible(false);
                  }}
                >
                  稍后配置
                </Button>
              </Space>
            </div>
          )}
        </div>
      </Modal>
    </>
  );
}
