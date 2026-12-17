'use client';

import React, { useState, useEffect, useRef, useCallback, useMemo } from 'react';
import { Select, Input, Button, Typography, Tag, App, Progress, Spin } from 'antd';
import {
  BugOutlined,
  PlayCircleOutlined,
  CodeOutlined,
  ThunderboltOutlined
} from '@ant-design/icons';
import apiService from '../../api/apiService';
import { useTaskManager, TaskStatus } from '@/contexts/TaskManagerContext';
import { useAsyncTask } from '@/hooks/useAsyncTask';
import { usePersistentStateEx } from '@/hooks/usePersistentState';
import { ToolWorkspaceShell } from '@/components/layout/ToolWorkspaceShell';
import { normalizeToolsResponse } from '../toolResponse';

const { Text } = Typography;
const { TextArea } = Input;
const DEBUG_OUTPUT_LIMIT_BYTES = 200 * 1024;
const DEBUG_EXECUTION_TIMEOUT_SECONDS = 120;
const MAX_EXTRACTED_PREVIEW_ROWS = 5000;

// 移除所有 ANSI 转义序列，返回纯文本
const stripAnsi = (text: string): string =>
  text.replace(/\x1b\[[0-9;]*[a-zA-Z]/g, '').replace(/\x1b\][^\x07]*\x07/g, '');

interface Tool {
  id: number;
  name: string;
  module: string;
  execution_type: string;
  enabled: boolean;
  command: string;
  // 新字段
  tool_file_type?: string;
  tool_file_name?: string;
  tool_args?: string;
  output_file_path?: string;
  // 旧字段
  extract_regex?: string;
  output_type?: string;
  extract_column?: string;
  file_format?: string;
  description?: string;
  timeout?: number;
}

interface TestResult {
  success: boolean;
  message?: string;
  output?: string;
  error?: string;
  duration?: number;
  command?: string;
  status_code?: number;
  exit_code?: number;
  execution_time?: number;
  output_truncated?: boolean;
  output_total_bytes?: number;
}

const ExternalToolDebugPage: React.FC = () => {
  const { message } = App.useApp();
  const { addTask, updateTask } = useTaskManager();
  const taskManagerIdRef = useRef<string | null>(null);
  const [toolDebugTaskManagerId, setToolDebugTaskManagerId] = usePersistentStateEx<string | null>(
    'tools-debug:task-manager-id',
    null,
    { driver: 'indexeddb', debounceMs: 0 },
  );
  const [tools, setTools] = useState<Tool[]>([]);
  const [selectedTool, setSelectedTool] = useState<Tool | null>(null);
  const [selectedToolId, setSelectedToolId] = usePersistentStateEx<number | null>(
    'tools-debug:selected-tool-id',
    null,
    { driver: 'indexeddb', debounceMs: 200 },
  );
  const [searchText] = useState('');
  // 可调试的配置（用户可修改）
  const [toolArgs, setToolArgs] = usePersistentStateEx('tools-debug:tool-args', '', { driver: 'indexeddb', debounceMs: 300 });               // 工具参数（可调试）
  const [outputType, setOutputType] = usePersistentStateEx('tools-debug:output-type', 'stdout', { driver: 'indexeddb', debounceMs: 300 });     // 输出方式
  const [outputFilePath, setOutputFilePath] = usePersistentStateEx('tools-debug:output-file-path', '', { driver: 'indexeddb', debounceMs: 300 });   // 输出文件路径
  const [regexInput, setRegexInput] = usePersistentStateEx('tools-debug:extract-regex', '', { driver: 'indexeddb', debounceMs: 300 });           // 正则表达式
  const [extractColumn, setExtractColumn] = usePersistentStateEx('tools-debug:extract-column', '', { driver: 'indexeddb', debounceMs: 300 });     // 提取列
  const [fileFormat, setFileFormat] = usePersistentStateEx('tools-debug:file-format', 'csv', { driver: 'indexeddb', debounceMs: 300 });        // 文件格式
  // 只读配置（从工具管理读取，显示用）
  const [toolFileType, setToolFileType] = useState('');       // 工具类型（只读）
  const [toolFileName, setToolFileName] = useState('');       // 工具文件名（只读）
  // 其他状态：调试输出可能非常大，不持久化，避免 IndexedDB 压缩/恢复拖慢 /tools/debug。
  const [testResult, setTestResult] = useState<TestResult | null>(null);
  const { loading: testing, progress: testProgress, statusMessage: testStatusMessage, submit: submitToolDebug, cancel: cancelToolDebug, setCallbacks: setToolDebugCallbacks } = useAsyncTask<TestResult>('tools-debug:execute', { interval: 1500 });
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [showOriginalOutput, setShowOriginalOutput] = useState(false);  // 是否显示原始输出

  // 加载外部工具列表
  useEffect(() => {
    loadTools();
  }, []);

  const sanitizedOutput = useMemo(
    () => stripAnsi(testResult?.output || ''),
    [testResult?.output],
  );

  const extractedData = useMemo(() => {
    if (!regexInput || !sanitizedOutput) {
      return [];
    }
    try {
      const regex = new RegExp(regexInput, 'gm');
      const matches: string[] = [];
      for (const match of sanitizedOutput.matchAll(regex)) {
        matches.push(match.length > 1 && match[1] !== undefined ? match[1] : match[0]);
        if (matches.length >= MAX_EXTRACTED_PREVIEW_ROWS) {
          break;
        }
      }
      return matches;
    } catch (error) {
      console.error('正则表达式错误:', error);
      return [];
    }
  }, [regexInput, sanitizedOutput]);

  const loadTools = async () => {
    try {
      setLoading(true);
      const response = await apiService.tools.getAll();
      const allTools = normalizeToolsResponse(response);

      // 只显示外部工具（external_command）
      const externalTools = allTools.filter((t: Tool) =>
        ['external', 'external_command', 'binary', 'exe'].includes(t.execution_type),
      );

      setTools(externalTools);

      if (externalTools.length === 0) {
        message.warning('未找到任何外部工具，请先在工具管理中导入外部工具');
      }
    } catch (error) {
      console.error('❌ 加载工具失败:', error);
      message.error('加载工具列表失败');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (!selectedToolId || selectedTool || tools.length === 0) {
      return;
    }

    const restored = tools.find((tool) => tool.id === selectedToolId);
    if (!restored) {
      return;
    }

    setSelectedTool(restored);
    setToolFileType(restored.tool_file_type || restored.command?.split(' ')[0] || 'exe');
    setToolFileName(restored.tool_file_name || restored.command?.split(' ')[0] || '');
  }, [selectedTool, selectedToolId, tools]);

  // 处理工具选择
  const handleSelectTool = (toolId: number) => {
    const tool = tools.find(t => t.id === toolId);
    setSelectedTool(tool || null);
    setSelectedToolId(tool?.id ?? null);

    // 加载只读字段（从工具管理读取，仅显示）
    setToolFileType(tool?.tool_file_type || tool?.command?.split(' ')[0] || 'exe');
    setToolFileName(tool?.tool_file_name || tool?.command?.split(' ')[0] || '');

    // 加载可调试字段（用户可修改）
    setToolArgs(tool?.tool_args || '');
    setOutputType(tool?.output_type || 'stdout');
    setOutputFilePath(tool?.output_file_path || '');
    setRegexInput(tool?.extract_regex || '');
    setExtractColumn(tool?.extract_column || '');
    setFileFormat(tool?.file_format || 'csv');

    setTestResult(null);
  };

  const normalizeTestResult = useCallback((result: any): TestResult => ({
    success: result?.success !== false,
    message: result?.message || (result?.success ? '执行成功' : '执行失败'),
    output: result?.output || '',
    error: result?.error || result?.error_msg,
    duration: result?.duration ?? result?.execution_time ?? 0,
    execution_time: result?.execution_time,
    command: result?.command,
    status_code: result?.status_code,
    exit_code: result?.exit_code,
    output_truncated: result?.output_truncated,
    output_total_bytes: result?.output_total_bytes,
  }), []);

  const applyToolDebugSuccess = useCallback((result: any, toolName?: string) => {
    const payload = result?.success !== undefined || result?.output !== undefined || result?.error !== undefined
      ? result
      : (result?.data || result?.result || result);
    const nextResult = normalizeTestResult(payload);
    setTestResult(nextResult);

    if (nextResult.success) {
      message.success('工具执行成功');
      const managerTaskId = taskManagerIdRef.current || toolDebugTaskManagerId;
      if (managerTaskId) {
        updateTask(managerTaskId, {
          status: TaskStatus.COMPLETED,
          progress: 100,
          metadata: { route: '/tools/debug', summary: `${toolName || selectedTool?.name || '外部工具'} 执行成功` },
        });
        taskManagerIdRef.current = null;
        setToolDebugTaskManagerId(null);
      }
    } else {
      message.error('工具执行失败');
      const managerTaskId = taskManagerIdRef.current || toolDebugTaskManagerId;
      if (managerTaskId) {
        updateTask(managerTaskId, {
          status: TaskStatus.FAILED,
          error: nextResult.error || nextResult.message,
        });
        taskManagerIdRef.current = null;
        setToolDebugTaskManagerId(null);
      }
    }
  }, [message, normalizeTestResult, selectedTool?.name, setTestResult, setToolDebugTaskManagerId, toolDebugTaskManagerId, updateTask]);

  const applyToolDebugError = useCallback((error: any) => {
    console.error('🔧 执行错误:', error);
    const errorMessage = error instanceof Error ? error.message : '未知错误';
    setTestResult({
      success: false,
      message: '网络请求失败',
      error: errorMessage,
      duration: 0
    });
    message.error('执行失败');
    const managerTaskId = taskManagerIdRef.current || toolDebugTaskManagerId;
    if (managerTaskId) {
      updateTask(managerTaskId, {
        status: TaskStatus.FAILED,
        error: errorMessage,
      });
      taskManagerIdRef.current = null;
      setToolDebugTaskManagerId(null);
    }
  }, [message, setTestResult, setToolDebugTaskManagerId, toolDebugTaskManagerId, updateTask]);

  useEffect(() => {
    setToolDebugCallbacks(
      (result: any) => applyToolDebugSuccess(result),
      applyToolDebugError,
    );
  }, [applyToolDebugError, applyToolDebugSuccess, setToolDebugCallbacks]);

  // 执行工具测试
  const handleExecuteTest = async () => {
    if (!selectedTool) {
      message.warning('请选择工具');
      return;
    }

    const currentTool = selectedTool;
    const parameters: any = {};
    const configuredTimeout = Number(currentTool.timeout || DEBUG_EXECUTION_TIMEOUT_SECONDS);

    // 如果用户修改了参数，传递给后端
    if (toolArgs.trim()) {
      parameters.command = toolArgs.trim();
    }
    parameters.timeout = Math.max(1, Math.min(configuredTimeout, 300));
    parameters.output_limit = DEBUG_OUTPUT_LIMIT_BYTES;
    parameters._session_id = `tools_debug_${currentTool.id}_${Date.now()}`;

    // 🔥 传递文件格式和提取列配置（用于CSV/XLSX解析）
    if (outputType === 'file') {
      parameters.file_format = fileFormat;
      if (extractColumn.trim()) {
        parameters.extract_column = extractColumn.trim();
      }
      if (outputFilePath.trim()) {
        parameters.output_file_path = outputFilePath.trim();
      }
    }

    // 🔥 传递正则表达式配置（用于命令行输出解析）
    if (outputType === 'stdout' && regexInput.trim()) {
      parameters.extract_regex = regexInput.trim();
    }

    setTestResult(null);
    taskManagerIdRef.current = addTask({
      name: `工具调试: ${currentTool.name}`,
      type: 'tool-debug',
      metadata: { route: '/tools/debug' },
    });
    setToolDebugTaskManagerId(taskManagerIdRef.current);
    if (taskManagerIdRef.current) {
      updateTask(taskManagerIdRef.current, {
        status: TaskStatus.RUNNING,
        progress: 15,
      });
    }

    submitToolDebug(
      () => apiService.tools.executeExternalDebugAsync(currentTool, parameters),
      (result: any) => applyToolDebugSuccess(result, currentTool.name),
      applyToolDebugError,
    );
  };

  // 保存调试配置到工具
  const handleSaveConfig = async () => {
    if (!selectedTool) {
      message.warning('请先选择一个工具');
      return;
    }

    try {
      setSaving(true);

      // 构建更新数据（只包含可调试的配置，不包括工具类型和文件名）
      const updateData: any = {
        // 可调试字段
        tool_args: toolArgs || null,                    // 工具参数
        output_type: outputType,                        // 输出方式
        output_file_path: outputFilePath || null,       // 输出文件路径
        extract_regex: regexInput || null,              // 正则表达式
      };

      // 如果是文件输出，添加额外字段
      if (outputType === 'file') {
        updateData.extract_column = extractColumn || null;  // 提取列
        updateData.file_format = fileFormat;                // 文件格式
      }

      // 调用专门的调试配置更新 API
      const token = localStorage.getItem('token');
      const response = await fetch(`/api/v1/tools/${selectedTool.id}/debug-config`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': token ? `Bearer ${token}` : '',
        },
        body: JSON.stringify(updateData),
      });

      const result = await response.json();

      if (result.success) {
        message.success(`调试配置已保存到工具: ${selectedTool.name}`);
      } else {
        message.error(result.message || '保存配置失败');
        console.error('❌ 保存配置失败:', result);
      }

    } catch (error) {
      console.error('💾 保存配置失败:', error);
      message.error('保存配置失败');
    } finally {
      setSaving(false);
    }
  };

  // 过滤工具
  const filteredTools = tools.filter(tool =>
    tool.name.toLowerCase().includes(searchText.toLowerCase()) ||
    tool.description?.toLowerCase().includes(searchText.toLowerCase())
  );

  // 工具配置面板内容
  const renderToolConfigPanel = () => (
    <>
            {/* 工具选择 */}
            <div className="tool-sidebar-field">
              <Text strong className="tool-debug-section-title">
                选择工具
              </Text>
              <Select
                className="tool-debug-full"
                placeholder="选择要测试的外部工具"
                value={selectedTool?.id}
                onChange={handleSelectTool}
                loading={loading}
                showSearch
                optionFilterProp="children"
              >
                {filteredTools.map(tool => (
                  <Select.Option key={tool.id} value={tool.id}>
                    {tool.name}
                  </Select.Option>
                ))}
              </Select>
              {!loading && tools.length === 0 && (
                <Text type="secondary" className="tool-debug-help-text">
                  未找到外部工具，请先在工具管理中添加
                </Text>
              )}
            </div>

            {/* 工具信息显示（只读） */}
            {selectedTool && (toolFileType || toolFileName) && (
              <div className="app-message-strip tool-debug-tool-info">
                <div className="app-message-copy">
                  <Text strong className="tool-debug-section-title">
                    工具信息（来自工具管理）
                  </Text>
                  <div className="tool-inline-actions">
                    {toolFileType && (
                      <div>
                        <Text type="secondary">类型: </Text>
                        <Tag color="blue">{toolFileType.toUpperCase()}</Tag>
                      </div>
                    )}
                    {toolFileName && (
                      <div>
                        <Text type="secondary">文件: </Text>
                        <Text code>{toolFileName}</Text>
                      </div>
                    )}
                  </div>
                </div>
              </div>
            )}

            {/* 工具参数（可调试） */}
            <div className="tool-sidebar-field">
              <Text strong className="tool-debug-section-title">
                工具参数
              </Text>
              <Input
                placeholder="-dL {input_file} -all -silent"
                value={toolArgs}
                onChange={(e) => setToolArgs(e.target.value)}
                disabled={!selectedTool}
                style={{ fontFamily: 'Monaco, Consolas, monospace' }}
              />
              <Text type="secondary" className="tool-debug-help-text">
                💡 支持占位符: {'{'}input_file{'}'} (批量输入文件) 和 {'{'}value{'}'} (单个值)
              </Text>
            </div>

            {/* 输出处理方式 */}
            <div className="tool-sidebar-field">
              <Text strong className="tool-debug-section-title">
                输出处理方式
              </Text>
              <Select
                className="tool-debug-full"
                value={outputType}
                onChange={setOutputType}
                disabled={!selectedTool}
              >
                <Select.Option value="stdout">命令行输出</Select.Option>
                <Select.Option value="file">文件输出</Select.Option>
              </Select>
            </div>

            {/* 命令行输出模式 */}
            {outputType === 'stdout' && (
              <div className="tool-sidebar-field">
                <Text strong className="tool-debug-section-title">
                  输出正则匹配
                </Text>
                <Input
                  placeholder="输入正则表达式提取数据，例如：\]\s*([0-9.]+:[0-9]+)\s*open"
                  value={regexInput}
                  onChange={(e) => setRegexInput(e.target.value)}
                  disabled={!selectedTool}
                  style={{ fontFamily: 'Monaco, Consolas, monospace' }}
                />
                <Text type="secondary" className="tool-debug-help-text">
                  可选：用于从输出中提取匹配的数据
                </Text>
              </div>
            )}

            {/* 文件输出模式 */}
            {outputType === 'file' && (
              <>
                <div className="tool-sidebar-field">
                  <Text strong className="tool-debug-section-title">
                    文件配置
                  </Text>
                  <div className="tool-text-split">
                    <div style={{ flex: '0 0 30%' }}>
                      <Text type="secondary" className="tool-debug-help-text tool-debug-block-label">
                        文件格式
                      </Text>
                      <Select
                        className="tool-debug-full"
                        value={fileFormat}
                        onChange={setFileFormat}
                        disabled={!selectedTool}
                      >
                        <Select.Option value="csv">CSV</Select.Option>
                        <Select.Option value="json">JSON</Select.Option>
                        <Select.Option value="txt">TXT</Select.Option>
                      </Select>
                    </div>

                    <div style={{ flex: '1' }}>
                      <Text type="secondary" className="tool-debug-help-text tool-debug-block-label">
                        输出文件路径
                      </Text>
                      <Input
                        placeholder="output.json 或 results/scan.csv"
                        value={outputFilePath}
                        onChange={(e) => setOutputFilePath(e.target.value)}
                        disabled={!selectedTool}
                        style={{ fontFamily: 'Monaco, Consolas, monospace' }}
                      />
                    </div>
                  </div>
                  <Text type="secondary" className="tool-debug-help-text">
                    💡 文件路径相对于工具目录
                  </Text>
                </div>

                <div className="tool-sidebar-field">
                  <Text strong className="tool-debug-section-title">
                    提取列
                  </Text>
                  <Input
                    placeholder="例如：url 或 第1列"
                    value={extractColumn}
                    onChange={(e) => setExtractColumn(e.target.value)}
                    disabled={!selectedTool}
                    style={{ fontFamily: 'Monaco, Consolas, monospace' }}
                  />
                  <Text type="secondary" className="tool-debug-help-text">
                    可选：指定要提取的列名或列号
                  </Text>
                </div>
              </>
            )}

            {/* 执行按钮 */}
            <Button
              type="primary"
              icon={<ThunderboltOutlined />}
              onClick={handleExecuteTest}
              loading={testing}
              disabled={!selectedTool}
              block
              size="large"
              className="tool-page-primary-btn tool-debug-action"
            >
              {testing ? '执行中...' : '执行测试'}
            </Button>

            {/* 保存配置按钮 */}
            <Button
              icon={<ThunderboltOutlined />}
              onClick={handleSaveConfig}
              loading={saving}
              disabled={!selectedTool}
              block
              size="large"
              className="tool-debug-action"
            >
              保存调试配置
            </Button>
    </>
  );

  const toolStatusLabel = testing ? '执行中' : selectedTool ? '已选择' : '待命';

  return (
    <ToolWorkspaceShell
      title="工具调试"
      meta={
        <>
          <span>外部工具 {tools.length}</span>
          <span>{selectedTool ? `当前 ${selectedTool.name}` : '未选择工具'}</span>
        </>
      }
      badges={<Tag color={testing ? 'processing' : selectedTool ? 'blue' : 'default'}>{toolStatusLabel}</Tag>}
      sidebarWidth={320}
      sidebar={
        <div className="tool-sidebar-card">
          <div className="tool-sidebar-card-header">
            <CodeOutlined />
            <span>工具配置</span>
          </div>
          <div className="tool-sidebar-card-body">
            {renderToolConfigPanel()}
          </div>
        </div>
      }
    >
      <div className="tool-pane">
        <div className="tool-pane-header">
          <div className="tool-pane-title">
            <PlayCircleOutlined />
            <span>执行结果</span>
          </div>
          <div className="tool-inline-actions">
            {outputType === 'stdout' && testResult && regexInput && extractedData.length > 0 ? (
              <>
                <Button size="small" type={showOriginalOutput ? 'default' : 'primary'} onClick={() => setShowOriginalOutput(false)}>
                  提取输出 ({extractedData.length})
                </Button>
                <Button size="small" type={showOriginalOutput ? 'primary' : 'default'} onClick={() => setShowOriginalOutput(true)}>
                  原始输出
                </Button>
              </>
            ) : null}
            {testResult?.command ? (
              <code className="tool-debug-command-chip">
                {testResult.command}
              </code>
            ) : null}
          </div>
        </div>
        <div className="tool-pane-body tool-debug-result-body">
          {testing ? (
            <div className="tool-debug-inline-running">
              <div className="tool-debug-inline-row">
                <Spin size="small" />
                <span>正在执行 {selectedTool?.name || '外部工具'}</span>
                <Tag color="processing">{Math.round(testProgress || 0)}%</Tag>
                <Button size="small" onClick={cancelToolDebug}>停止</Button>
              </div>
              <Progress
                percent={Math.max(0, Math.min(100, Math.round(testProgress || 0)))}
                showInfo={false}
                size="small"
                className="tool-debug-progress"
              />
              <div className="tool-debug-loader-note">
                {testStatusMessage || '任务已进入后台队列，页面切换后会自动恢复'}
              </div>
            </div>
          ) : !testResult ? (
            <div className="tool-empty-state tool-debug-empty">
              <BugOutlined className="tool-debug-empty-icon" />
              <div>等待执行测试...</div>
            </div>
          ) : (
            <div className="tool-debug-output-shell">
              <Text strong className="tool-debug-output-title">
                {outputType === 'stdout' && regexInput && extractedData.length > 0 && !showOriginalOutput
                  ? '提取输出'
                  : '标准输出'}
              </Text>
              {testResult.output_truncated ? (
                <div className="app-message-strip tool-debug-output-meta">
                  输出较大，已返回轻量预览
                  {testResult.output_total_bytes ? `（原始约 ${testResult.output_total_bytes} 字节）` : ''}
                </div>
              ) : null}
              <div className="brute-terminal-container app-terminal-box tool-debug-terminal">
                {outputType === 'stdout' && regexInput && extractedData.length > 0 && !showOriginalOutput ? (
                  <div
                    className="brute-terminal-output"
                    style={{ margin: 0, padding: 0, whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}
                  >
                    {extractedData.join('\n')}
                  </div>
                ) : sanitizedOutput ? (
                  <div
                    className="brute-terminal-output"
                    style={{ margin: 0, padding: 0, whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}
                  >
                    {sanitizedOutput}
                  </div>
                ) : testResult.error ? (
                  <div className="terminal-output-error" style={{ margin: 0, padding: 0 }}>
                    <div className="tool-debug-error-title">错误信息:</div>
                    {testResult.error}
                  </div>
                ) : (
                  <div className="terminal-output-empty tool-debug-terminal-empty">
                    工具执行完成，但没有输出内容
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </ToolWorkspaceShell>
  );
};

export default ExternalToolDebugPage;
