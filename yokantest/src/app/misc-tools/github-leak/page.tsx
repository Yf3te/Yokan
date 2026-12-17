'use client';

import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  App,
  Badge,
  Button,
  Descriptions,
  Empty,
  Form,
  Input,
  Modal,
  Select,
  Tag,
  Tooltip,
} from 'antd';
import {
  FileTextOutlined,
  GithubOutlined,
  SearchOutlined,
} from '@ant-design/icons';
import apiService from '../../api/apiService';
import { useTaskManager, TaskStatus } from '@/contexts/TaskManagerContext';
import { usePersistentStateEx } from '@/hooks/usePersistentState';
import { useGlobalPolling } from '@/hooks/useGlobalPolling';
import { MiscConfigButton, MiscResultsWorkspace } from '@/components/layout/MiscResultsWorkspace';
import YokanVirtualTable from '@/components/YokanVirtualTable';
import { tableContainerStyle } from '@/app/projects/[id]/settlement/views/shared';
import { useBufferedResultPersistence } from '@/hooks/useBufferedResultPersistence';

const { TextArea } = Input;

const sensitiveTypes = [
  { label: '全部', value: '' },
  { label: '环境变量文件', value: '环境变量文件' },
  { label: '配置文件', value: '配置文件' },
  { label: '敏感关键词', value: '敏感关键词' },
  { label: '凭证文件', value: '凭证文件' },
  { label: '私钥文件', value: '私钥文件' },
  { label: '数据库配置', value: '数据库配置' },
];

const riskColors: Record<string, string> = {
  '严重': '#ff4d4f',
  '高危': '#fa8c16',
  '中危': '#faad14',
  '低危': '#52c41a',
};

interface GitHubLeakResult {
  id: number;
  task_id: number;
  repository: string;
  file_path: string;
  file_url: string;
  leak_type: string;
  content: string;
  severity: string;
  description: string;
  found_at: string;
  verified: boolean;
  false_positive: boolean;
}

interface GitHubLeakTask {
  id: number;
  name: string;
  domain: string;
  status: string;
  progress: number;
  total_results: number;
  created_at: string;
  error_message?: string;
}

function extractTasks(payload: any): GitHubLeakTask[] {
  const candidates = [
    payload?.tasks,
    payload?.data?.tasks,
    payload?.data?.items,
    payload?.items,
    Array.isArray(payload) ? payload : null,
  ];

  const list = candidates.find(Array.isArray);
  return Array.isArray(list) ? list : [];
}

function extractResults(payload: any): GitHubLeakResult[] {
  const candidates = [
    payload?.results,
    payload?.data?.results,
    payload?.data?.items,
    payload?.items,
    Array.isArray(payload?.data) ? payload.data : null,
    Array.isArray(payload) ? payload : null,
  ];

  const list = candidates.find(Array.isArray);
  return Array.isArray(list) ? list : [];
}

function getTaskStatusLabel(status?: string) {
  return status === 'completed'
    ? '完成'
    : status === 'running'
      ? '运行中'
      : status === 'failed'
        ? '失败'
        : (status === 'cancelled' || status === 'stopped')
          ? '已停止'
          : '待命';
}

export default function GitHubLeakPage() {
  const { message } = App.useApp();
  const [form] = Form.useForm();
  const { addTask, updateTask } = useTaskManager();
  const taskManagerIdRef = useRef<string | null>(null);
  const [loading, setLoading] = useState(false);
  const { polling: scanning, taskId: pollingTaskId, start: startPoll, stop: stopPoll, setPollFn } = useGlobalPolling('github-leak', { interval: 2000 });
  const [tasks, setTasks] = usePersistentStateEx<GitHubLeakTask[]>(
    'misc-tool-result-github-leak-tasks', [],
    { driver: 'indexeddb', debounceMs: 1000, compress: true }
  );
  const [results, setResults] = useState<GitHubLeakResult[]>([]);
  const resultsRef = useRef<GitHubLeakResult[]>([]);
  const [selectedTask, setSelectedTask, , selectedTaskMeta] = usePersistentStateEx<GitHubLeakTask | null>(
    'misc-tool-result-github-leak-selected-task',
    null,
    { driver: 'indexeddb', debounceMs: 500, compress: true }
  );
  const [selectedResult, setSelectedResult] = useState<GitHubLeakResult | null>(null);
  const [detailModalVisible, setDetailModalVisible] = useState(false);
  const [filterType, setFilterType] = useState('');
  const [filterRisk, setFilterRisk] = useState('');
  const [filterRepository, setFilterRepository] = useState('');
  const [filterFileName, setFilterFileName] = useState('');
  const [filterKeyword, setFilterKeyword] = useState('');
  const [stats, setStats] = useState({ total: 0, critical: 0, high: 0, medium: 0, low: 0 });
  const [searchMode, setSearchMode] = useState<'custom' | 'system'>('custom'); // 默认自定义搜索
  const initialLoadDoneRef = useRef(false);
  const activeTaskIdRef = useRef<number | null>(null);
  const resultPersistence = useBufferedResultPersistence<GitHubLeakResult>({
    storageKey: 'misc-tool-results:github-leak',
    taskId: selectedTask?.id,
    chunkFlushCount: 100,
    chunkFlushMs: 5000,
  });
  const activeFilterCount = [
    filterType,
    filterRisk,
    filterRepository.trim(),
    filterFileName.trim(),
    filterKeyword.trim(),
  ].filter(Boolean).length;

  // 从全局配置加载 GitHub Token
  const loadGitHubToken = async () => {
    try {
      const response = await apiService.settings.getGlobalConfig();
      let configData = null;
      if (response.data?.success && response.data?.data) {
        configData = response.data.data;
      } else if (response.data) {
        configData = response.data;
      }
      if (configData?.github?.token) {
        form.setFieldsValue({ github_token: configData.github.token });
      }
    } catch (error) {
      console.error('加载GitHub Token失败:', error);
    }
  };

  const updateStats = (data: GitHubLeakResult[]) => {
    setStats({
      total: data.length,
      critical: data.filter(r => r.severity === '严重').length,
      high: data.filter(r => r.severity === '高危').length,
      medium: data.filter(r => r.severity === '中危').length,
      low: data.filter(r => r.severity === '低危').length,
    });
  };

  useEffect(() => {
    resultsRef.current = results;
  }, [results]);

  // 加载任务结果
  const loadTaskResults = useCallback(async (taskId: number) => {
    const shouldUseFullCache = !filterRisk && !filterType;
    try {
      if (shouldUseFullCache) {
        const cached = await resultPersistence.loadFinal(taskId);
        if (cached.length > 0) {
          resultsRef.current = cached;
          setResults(cached);
          updateStats(cached);
        }
      }

      const pageSize = 500;
      let page = 1;
      let total = Number.POSITIVE_INFINITY;
      const allResults: GitHubLeakResult[] = [];

      while (allResults.length < total && page <= 200) {
        const response = await apiService.githubLeak.getTaskResults(taskId, {
          severity: filterRisk,
          leak_type: filterType,
          page,
          page_size: pageSize,
        });
        const payload = response?.data || {};
        const batch = extractResults(payload);
        total = typeof payload.total === 'number' ? payload.total : batch.length;
        allResults.push(...batch);
        if (batch.length === 0 || batch.length < pageSize) {
          break;
        }
        page += 1;
      }

      const seen = new Set<number | string>();
      const nextResults = allResults.filter((item) => {
        const key = item.id ?? `${item.repository}:${item.file_path}:${item.leak_type}:${item.content}`;
        if (seen.has(key)) return false;
        seen.add(key);
        return true;
      });
      setResults(nextResults);
      resultsRef.current = nextResults;
      updateStats(nextResults);
      if (shouldUseFullCache) {
        await resultPersistence.saveFinal(nextResults, taskId);
      }
    } catch (error) {
      console.error('加载结果失败:', error);
      if (resultsRef.current.length === 0) {
        const cached = await resultPersistence.loadFinal(taskId);
        if (cached.length > 0) {
          resultsRef.current = cached;
          setResults(cached);
          updateStats(cached);
        }
      }
      message.error('加载结果失败，已保留本地持久化结果');
    }
  }, [filterRisk, filterType, message, resultPersistence.loadFinal, resultPersistence.saveFinal]);

  // 加载任务列表
  const loadTasks = useCallback(async (autoSelectFirst: boolean = false) => {
    setLoading(true);
    try {
      const response = await apiService.githubLeak.getTasks();
      const nextTasks = extractTasks(response?.data);
      setTasks(nextTasks);

      if (nextTasks.length > 0) {
        const updatedSelectedTask = selectedTask
          ? nextTasks.find((t: GitHubLeakTask) => t.id === selectedTask.id)
          : null;
        const nextSelectedTask = autoSelectFirst
          ? (updatedSelectedTask || nextTasks[0])
          : updatedSelectedTask;

        if (nextSelectedTask) {
          setSelectedTask(nextSelectedTask);
          void loadTaskResults(nextSelectedTask.id);
        } else if (selectedTask) {
          setSelectedTask(null);
          setResults([]);
          resultsRef.current = [];
          updateStats([]);
        }
      } else if (!autoSelectFirst && selectedTask) {
        setSelectedTask(null);
        setResults([]);
        resultsRef.current = [];
        updateStats([]);
      }
    } catch (error) {
      console.error('加载任务列表失败:', error);
      setTasks([]);
    } finally {
      setLoading(false);
    }
  }, [loadTaskResults, selectedTask, setResults, setSelectedTask, setTasks]);

  // 轮询函数
  const pollFn = useCallback(async (taskId: string | number): Promise<{ done: boolean }> => {
    if (!activeTaskIdRef.current || activeTaskIdRef.current !== Number(taskId)) {
      return { done: true };
    }

    try {
      const response = await apiService.githubLeak.getTask(Number(taskId));
      if (!activeTaskIdRef.current || activeTaskIdRef.current !== Number(taskId)) {
        return { done: true };
      }
      if (response.data) {
        const task = response.data;
        if (task.status === 'completed' || task.status === 'failed' || task.status === 'cancelled' || task.status === 'stopped') {
          activeTaskIdRef.current = null;
          if (taskManagerIdRef.current) {
            updateTask(taskManagerIdRef.current, {
              status: task.status === 'completed'
                ? TaskStatus.COMPLETED
                : (task.status === 'cancelled' || task.status === 'stopped' ? TaskStatus.CANCELLED : TaskStatus.FAILED),
              progress: 100,
              metadata: { route: '/misc-tools/github-leak', summary: task.status === 'completed' ? `发现 ${task.total_results} 个潜在泄露` : undefined },
              error: task.status === 'failed' ? (task.error_message || '未知错误') : undefined,
            });
          }
          setSelectedTask(task);
          loadTaskResults(Number(taskId));
          loadTasks();
          if (task.status === 'completed') message.success(`扫描完成，发现 ${task.total_results} 个潜在泄露`);
          else if (task.status === 'cancelled' || task.status === 'stopped') message.warning('扫描已停止');
          else message.error('扫描失败: ' + (task.error_message || '未知错误'));
          return { done: true };
        }
      }
    } catch (error) {
      return { done: true };
    }
    return { done: false };
  }, [loadTaskResults, loadTasks, message, setSelectedTask, updateTask]);

  // 注册轮询函数（恢复场景需要）
  useEffect(() => { setPollFn(pollFn); }, [pollFn, setPollFn]);

  const handleStartScan = async () => {
    try {
      const values = await form.validateFields();
      const keywords = values.keywords.split('\n').map((k: string) => k.trim()).filter((k: string) => k);
      if (keywords.length === 0) { message.warning('请输入至少一个关键词'); return; }

      message.loading('正在启动扫描任务...', 0);
      const previousTaskId = activeTaskIdRef.current || (pollingTaskId ? Number(pollingTaskId) : null);
      activeTaskIdRef.current = null;
      stopPoll();
      if (previousTaskId) {
        void apiService.githubLeak.cancelTask(previousTaskId).catch(() => {});
      }

      try {
        const response = await apiService.githubLeak.createTask({
          name: `扫描-${new Date().toLocaleString()}`,
          keywords, domain: keywords[0], max_results: 100,
          search_mode: searchMode,
        });
        message.destroy();
        if (response.data?.task_id) {
          activeTaskIdRef.current = Number(response.data.task_id);
          message.success('扫描任务已启动');
          taskManagerIdRef.current = addTask({
            name: 'GitHub泄露扫描', type: 'github-leak',
            metadata: { route: '/misc-tools/github-leak' },
          });
          startPoll(response.data.task_id, pollFn);
        }
      } catch (err: any) {
        message.destroy();
        message.error(err.response?.data?.error || '启动扫描失败');
      }
    } catch (error) {
      message.error('请填写必要信息');
    }
  };

  const handleStopPolling = () => {
    const currentTaskId = activeTaskIdRef.current || (pollingTaskId ? Number(pollingTaskId) : null);
    activeTaskIdRef.current = null;
    stopPoll();
    if (currentTaskId) {
      void apiService.githubLeak.cancelTask(currentTaskId).catch(() => {});
    }
    if (taskManagerIdRef.current) {
      updateTask(taskManagerIdRef.current, { status: TaskStatus.CANCELLED });
    }
    message.info('已请求停止扫描任务');
  };

  useEffect(() => {
    if (!selectedTaskMeta.hydrated || initialLoadDoneRef.current) {
      return;
    }
    initialLoadDoneRef.current = true;
    loadGitHubToken();
    loadTasks(!selectedTask); // 没有持久化选中任务时才自动选中第一个任务
  }, [loadTasks, selectedTask, selectedTaskMeta.hydrated]);

  useEffect(() => {
    if (selectedTask) {
      loadTaskResults(selectedTask.id);
    }
  }, [filterType, filterRisk, selectedTask]);

  const filteredResults = useMemo(() => {
    const repositoryNeedle = filterRepository.trim().toLowerCase();
    const fileNameNeedle = filterFileName.trim().toLowerCase();
    const keywordNeedle = filterKeyword.trim().toLowerCase();

    return results.filter((item) => {
      const repositoryMatch = !repositoryNeedle || item.repository.toLowerCase().includes(repositoryNeedle);
      const fileNameMatch = !fileNameNeedle || item.file_path.toLowerCase().includes(fileNameNeedle);
      const keywordMatch =
        !keywordNeedle ||
        item.content.toLowerCase().includes(keywordNeedle) ||
        item.description.toLowerCase().includes(keywordNeedle) ||
        item.leak_type.toLowerCase().includes(keywordNeedle) ||
        item.repository.toLowerCase().includes(keywordNeedle) ||
        item.file_path.toLowerCase().includes(keywordNeedle);

      return repositoryMatch && fileNameMatch && keywordMatch;
    });
  }, [filterRepository, filterFileName, filterKeyword, results]);

  const taskOptions = useMemo(
    () =>
      tasks.map((task) => ({
        label: `${task.name} · ${getTaskStatusLabel(task.status)} · ${task.total_results}`,
        value: task.id,
      })),
    [tasks]
  );

  const columns = [
    {
      title: '位置',
      key: 'location',
      width: 320,
      render: (_: unknown, record: GitHubLeakResult) => (
        <div className="github-leak-location-cell">
          <a
            href={`https://github.com/${record.repository}`}
            target="_blank"
            rel="noreferrer"
            className="github-leak-location-repo"
          >
            <GithubOutlined /> {record.repository}
          </a>
          <Tooltip title={record.file_path}>
            <a
              href={record.file_url}
              target="_blank"
              rel="noreferrer"
              className="github-leak-location-path"
            >
              <FileTextOutlined /> {record.file_path}
            </a>
          </Tooltip>
        </div>
      ),
    },
    {
      title: '命中',
      key: 'match',
      width: 140,
      render: (_: unknown, record: GitHubLeakResult) => {
        const color = riskColors[record.severity] || '#1890ff';
        return (
          <div className="github-leak-hit-cell">
            <Tag color="red">{record.leak_type}</Tag>
            <Tag style={{ background: color, color: '#fff', border: 'none' }}>
              {record.severity}
            </Tag>
          </div>
        );
      },
    },
    {
      title: '摘要',
      key: 'summary',
      render: (_: unknown, record: GitHubLeakResult) => (
        <div
          className="github-leak-summary-cell"
          onClick={() => {
            setSelectedResult(record);
            setDetailModalVisible(true);
          }}
          style={{ cursor: 'pointer' }}
        >
          <span className="github-leak-summary-title">{record.description || '未提供描述'}</span>
          <span className="github-leak-summary-snippet">
            {record.content?.trim() ? record.content.trim().slice(0, 140) : '未返回命中内容'}
          </span>
        </div>
      ),
    },
  ];

  const selectedTaskStatusColor = selectedTask?.status === 'completed'
    ? 'success'
    : selectedTask?.status === 'running'
    ? 'processing'
    : selectedTask?.status === 'failed'
    ? 'error'
    : (selectedTask?.status === 'cancelled' || selectedTask?.status === 'stopped')
    ? 'warning'
    : 'default';
  const resetFilters = () => {
    setFilterType('');
    setFilterRisk('');
    setFilterRepository('');
    setFilterFileName('');
    setFilterKeyword('');
  };

  return (
    <MiscResultsWorkspace
      title="GitHub 泄露扫描"
      meta={
        <>
          <span>任务 {tasks.length}</span>
          <span>{selectedTask ? `当前 #${selectedTask.id}` : '当前 无'}</span>
          <span>{scanning ? '轮询中' : `结果 ${filteredResults.length}/${results.length}`}</span>
        </>
      }
      configTitle="扫描配置"
      configWidth={460}
      config={
        <div className="misc-editorial-sidebar misc-tool-control-panel misc-config-panel">
          <div className="misc-editorial-stats">
            <div className="misc-editorial-stats-row">
              <Badge status={selectedTaskStatusColor} />
              <span className="misc-editorial-stats-task">{selectedTask ? `#${selectedTask.id} ${selectedTask.domain}` : '未选任务'}</span>
            </div>
            <dl className="misc-editorial-stats-grid">
              <div><dt>总</dt><dd>{stats.total}</dd></div>
              <div className="sev-critical"><dt>严</dt><dd>{stats.critical}</dd></div>
              <div className="sev-high"><dt>高</dt><dd>{stats.high}</dd></div>
              <div className="sev-mid"><dt>中低</dt><dd>{stats.medium + stats.low}</dd></div>
            </dl>
          </div>

          <div className="misc-editorial-divider" />

          <div className="misc-editorial-field">
            <label className="misc-editorial-label">筛选</label>
            <Input
              size="small"
              allowClear
              placeholder="仓库"
              value={filterRepository}
              onChange={(e) => setFilterRepository(e.target.value)}
            />
            <Input
              size="small"
              allowClear
              placeholder="文件名"
              value={filterFileName}
              onChange={(e) => setFilterFileName(e.target.value)}
            />
            <Input
              size="small"
              allowClear
              placeholder="关键字"
              prefix={<SearchOutlined style={{ fontSize: 10 }} />}
              value={filterKeyword}
              onChange={(e) => setFilterKeyword(e.target.value)}
            />
            <Select
              placeholder="泄露类型"
              value={filterType || undefined}
              onChange={(value) => setFilterType(value ?? '')}
              size="small"
              options={sensitiveTypes}
              allowClear
              style={{ width: '100%' }}
            />
            <Select
              placeholder="风险等级"
              value={filterRisk || undefined}
              onChange={(value) => setFilterRisk(value ?? '')}
              size="small"
              allowClear
              style={{ width: '100%' }}
              options={[
                { label: '全部', value: '' },
                { label: '严重', value: '严重' },
                { label: '高危', value: '高危' },
                { label: '中危', value: '中危' },
                { label: '低危', value: '低危' },
              ]}
            />
            {activeFilterCount > 0 ? (
              <Button size="small" type="text" onClick={resetFilters} block>
                清空筛选
              </Button>
            ) : null}
          </div>
        </div>
      }
    >
          <div className="misc-primary-toolbar github-leak-primary-toolbar">
            <Form form={form} className="misc-primary-target github-leak-keywords-form">
              <span className="misc-primary-label">关键词</span>
              <Form.Item
                name="keywords"
                rules={[{ required: true, message: '请输入关键词' }]}
                style={{ margin: 0 }}
              >
                <TextArea
                  placeholder={'example.com\nacme\n@example.com'}
                  className="misc-editorial-textarea"
                  style={{ fontSize: 11, resize: 'none' }}
                  rows={2}
                />
              </Form.Item>
            </Form>
            <div className="misc-primary-actions">
              <div className="misc-inline-segment">
                <label className={searchMode === 'custom' ? 'active' : ''}>
                  <input type="radio" checked={searchMode === 'custom'} onChange={() => setSearchMode('custom')} />
                  <span>自定义</span>
                </label>
                <label className={searchMode === 'system' ? 'active' : ''}>
                  <input type="radio" checked={searchMode === 'system'} onChange={() => setSearchMode('system')} />
                  <span>系统构建</span>
                </label>
              </div>
              <Button
                type="primary"
                size="small"
                onClick={handleStartScan}
                loading={scanning}
                className="swagger-primary-btn misc-editorial-action-primary misc-fileleak-button"
              >
                {scanning ? '扫描中' : '开始扫描'}
              </Button>
              <Button size="small" onClick={handleStopPolling} disabled={!scanning} className="swagger-flat-btn misc-fileleak-button">停止</Button>
              <Button size="small" onClick={() => loadTasks()} className="swagger-flat-btn misc-fileleak-button">刷新</Button>
              <Select
                size="small"
                allowClear
                value={selectedTask?.id}
                placeholder="历史任务"
                options={taskOptions}
                onChange={(value) => {
                  const task = tasks.find((item) => item.id === value) || null;
                  setSelectedTask(task);
                  if (task) {
                    void loadTaskResults(task.id);
                  } else {
                    setResults([]);
                    resultsRef.current = [];
                    updateStats([]);
                  }
                }}
                style={{ minWidth: 180 }}
              />
              <MiscConfigButton className="swagger-flat-btn" />
            </div>
          </div>
          <main className="misc-editorial-main">
            <div style={tableContainerStyle} className="app-table-pane-body">
              <YokanVirtualTable
                size="small"
                rowKey={(record) =>
                  String(record.id ?? `${record.repository}-${record.file_path}-${record.found_at}`)
                }
                loading={loading}
                dataSource={filteredResults}
                columns={columns}
                pagination={{
                  defaultPageSize: 15,
                  showSizeChanger: true,
                  showTotal: (total) => `共 ${total} 条`,
                }}
                locale={{
                  emptyText: (
                    <Empty
                      description={
                        selectedTask
                          ? results.length > 0
                            ? '结果已返回，但当前筛选条件下无匹配项'
                            : '该任务暂无结果'
                          : '请先创建扫描任务'
                      }
                    />
                  ),
                }}
                className="github-leak-table"
                tableLayout="fixed"
              />
            </div>
          </main>

      <Modal
        title="泄露详情"
        open={detailModalVisible}
        onCancel={() => setDetailModalVisible(false)}
        footer={null}
        width={650}
        centered
      >
        {selectedResult && (
          <Descriptions column={2} bordered size="small">
            <Descriptions.Item label="泄露类型">{selectedResult.leak_type}</Descriptions.Item>
            <Descriptions.Item label="风险等级">
              <Tag style={{ background: riskColors[selectedResult.severity], color: '#fff' }}>
                {selectedResult.severity}
              </Tag>
            </Descriptions.Item>
            <Descriptions.Item label="仓库" span={2}>
              <a
                href={`https://github.com/${selectedResult.repository}`}
                target="_blank"
                rel="noreferrer"
              >
                <GithubOutlined /> {selectedResult.repository}
              </a>
            </Descriptions.Item>
            <Descriptions.Item label="文件路径" span={2}>
              <a href={selectedResult.file_url} target="_blank" rel="noreferrer">
                {selectedResult.file_path}
              </a>
            </Descriptions.Item>
            <Descriptions.Item label="描述" span={2}>
              {selectedResult.description}
            </Descriptions.Item>
            <Descriptions.Item label="匹配内容" span={2}>
              <pre
                className="github-leak-code-block"
                style={{
                  padding: 10,
                  borderRadius: 4,
                  overflow: 'auto',
                  maxHeight: 180,
                  margin: 0,
                  fontSize: 11,
                }}
              >
                {selectedResult.content}
              </pre>
            </Descriptions.Item>
            <Descriptions.Item label="发现时间">
              {selectedResult.found_at ? new Date(selectedResult.found_at).toLocaleString() : '-'}
            </Descriptions.Item>
            <Descriptions.Item label="状态">
              {selectedResult.false_positive ? (
                <Badge status="default" text="误报" />
              ) : selectedResult.verified ? (
                <Badge status="error" text="已确认" />
              ) : (
                <Badge status="warning" text="待确认" />
              )}
            </Descriptions.Item>
          </Descriptions>
        )}
      </Modal>
    </MiscResultsWorkspace>
  );
}
