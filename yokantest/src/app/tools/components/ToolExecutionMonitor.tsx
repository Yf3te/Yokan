'use client';

import React, { useState, useEffect, useRef } from 'react';
import { App, Card, Table, Progress, Tag, Button, Space, Modal, Alert, Row, Col, Statistic, Timeline, Tooltip, Divider } from 'antd';
import { PlayCircleOutlined, PauseCircleOutlined, StopOutlined, ReloadOutlined, EyeOutlined, DownloadOutlined, DeleteOutlined, SettingOutlined } from '@ant-design/icons';
import apiService from '../../api/apiService';

interface ExecutionTask {
  id: string;
  tool_id: number;
  tool_name: string;
  target: string;
  status: string;
  progress: number;
  start_time: string;
  end_time?: string;
  elapsed_time: number;
  estimated_remaining: number;
  result_count: number;
  error_count: number;
  results?: any[];
  error_message?: string;
  logs?: ExecutionLog[];
  config?: any;
}

interface ExecutionLog {
  timestamp: string;
  level: string;
  message: string;
  details?: any;
}

interface ExecutionStats {
  total_tasks: number;
  running_tasks: number;
  completed_tasks: number;
  failed_tasks: number;
  success_rate: number;
  average_execution_time: number;
}

export default function ToolExecutionMonitor() {
  const { message } = App.useApp();
  const [tasks, setTasks] = useState<ExecutionTask[]>([]);
  const [stats, setStats] = useState<ExecutionStats | null>(null);
  const [loading, setLoading] = useState(false);
  const [detailModalVisible, setDetailModalVisible] = useState(false);
  const [configModalVisible, setConfigModalVisible] = useState(false);
  const [selectedTask, setSelectedTask] = useState<ExecutionTask | null>(null);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const intervalRef = useRef<NodeJS.Timeout | null>(null);

  const statusMap = {
    'pending': { color: 'default', text: '等待中' },
    'running': { color: 'processing', text: '执行中' },
    'paused': { color: 'warning', text: '已暂停' },
    'completed': { color: 'success', text: '已完成' },
    'failed': { color: 'error', text: '失败' },
    'cancelled': { color: 'default', text: '已取消' },
    'timeout': { color: 'error', text: '超时' }
  };

  const logLevelMap = {
    'INFO': { color: 'blue', text: '信息' },
    'WARN': { color: 'orange', text: '警告' },
    'ERROR': { color: 'red', text: '错误' },
    'DEBUG': { color: 'gray', text: '调试' }
  };

  const showExampleTasks = () => {
    const exampleTasks: ExecutionTask[] = [
      {
        id: '0',
        tool_id: 1,
        tool_name: '示例工具 - 端口扫描',
        target: 'example.com',
        status: 'completed',
        progress: 100,
        start_time: new Date(Date.now() - 300000).toISOString(),
        end_time: new Date().toISOString(),
        elapsed_time: 300,
        estimated_remaining: 0,
        result_count: 15,
        error_count: 0,
        logs: [
          { timestamp: new Date(Date.now() - 250000).toISOString(), level: 'INFO', message: '开始端口扫描' },
          { timestamp: new Date(Date.now() - 200000).toISOString(), level: 'INFO', message: '发现开放端口: 80, 443' },
          { timestamp: new Date().toISOString(), level: 'INFO', message: '扫描完成' }
        ]
      }
    ];
    setTasks(exampleTasks);
    message.info('显示示例执行任务，点击"刷新"获取真实数据');
  };

  const loadTasks = async () => {
    setLoading(true);
    try {
      const response = await apiService.tools.getExecutions();
      if (response.data && response.data.success) {
        const backendTasks = response.data.data || [];
        setTasks(backendTasks);
        if (backendTasks.length > 0) {
          console.log('从后端加载了真实执行任务数据');
        }
      } else {
        console.error('执行任务列表API返回错误:', response);
        showExampleTasks();
      }
    } catch (error) {
      console.error('加载执行任务失败:', error);
      showExampleTasks();
    } finally {
      setLoading(false);
    }
  };

  const loadStats = async () => {
    try {
      const response = await apiService.tools.getExecutionStats();
      if (response.data && response.data.success) {
        setStats(response.data.data);
      } else {
        console.error('执行统计API返回错误:', response);
        setStats(null);
      }
    } catch (error) {
      console.error('加载执行统计失败:', error);
      setStats(null);
    }
  };

  useEffect(() => {
    loadTasks();
    loadStats();
  }, []);

  useEffect(() => {
    if (autoRefresh) {
      intervalRef.current = setInterval(() => {
        const runningTasks = tasks.filter(t => t.status === 'running' || t.status === 'pending');
        if (runningTasks.length > 0) {
          loadTasks();
          loadStats();
        }
      }, 3000);
    } else {
      if (intervalRef.current) {
        clearInterval(intervalRef.current);
        intervalRef.current = null;
      }
    }

    return () => {
      if (intervalRef.current) {
        clearInterval(intervalRef.current);
      }
    };
  }, [autoRefresh, tasks]);

  const handleTaskControl = async (taskId: string, action: string) => {
    try {
      let response;
      switch (action) {
        case 'pause':
          response = await apiService.tools.pauseExecution(taskId);
          break;
        case 'resume':
          response = await apiService.tools.resumeExecution(taskId);
          break;
        case 'stop':
          response = await apiService.tools.stopExecution(taskId);
          break;
        case 'cancel':
          response = await apiService.tools.cancelExecution(taskId);
          break;
        case 'delete':
          response = await apiService.tools.deleteExecution(taskId);
          break;
        default:
          throw new Error('未知操作');
      }

      if (response.data && response.data.success) {
        message.success(`任务${action}成功`);
        loadTasks();
        loadStats();
      } else {
        message.error(`任务${action}失败: ${response.data?.message || '未知错误'}`);
      }
    } catch (error) {
      console.error(`任务${action}失败:`, error);
      message.error(`任务${action}失败，请检查网络连接`);
    }
  };

  const handleViewDetails = async (task: ExecutionTask) => {
    try {
      const response = await apiService.tools.getExecutionDetails(task.id);
      if (response.data && response.data.success) {
        setSelectedTask({ ...task, ...response.data.data });
        setDetailModalVisible(true);
      } else {
        setSelectedTask(task);
        setDetailModalVisible(true);
      }
    } catch (error) {
      console.error('获取任务详情失败:', error);
      setSelectedTask(task);
      setDetailModalVisible(true);
    }
  };

  const handleExportResults = async (taskId: string) => {
    try {
      const response = await apiService.tools.exportExecutionResults(taskId);
      if (response.data) {
        const blob = new Blob([JSON.stringify(response.data, null, 2)], { type: 'application/json' });
        const url = window.URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `tool_execution_${taskId}_${new Date().toISOString().split('T')[0]}.json`;
        a.click();
        window.URL.revokeObjectURL(url);
        message.success('执行结果导出成功');
      }
    } catch (error) {
      console.error('导出执行结果失败:', error);
      message.error('导出执行结果失败，请检查网络连接');
    }
  };

  const getStatusTag = (status: string) => {
    const statusInfo = statusMap[status as keyof typeof statusMap] || { color: 'default', text: status };
    return <Tag color={statusInfo.color}>{statusInfo.text}</Tag>;
  };

  const formatTime = (seconds: number) => {
    if (seconds < 60) return `${seconds}秒`;
    if (seconds < 3600) return `${Math.floor(seconds / 60)}分${seconds % 60}秒`;
    return `${Math.floor(seconds / 3600)}时${Math.floor((seconds % 3600) / 60)}分`;
  };

  const columns = [
    {
      title: '工具名称',
      dataIndex: 'tool_name',
      key: 'tool_name',
      width: 180,
      ellipsis: true,
    },
    {
      title: '目标',
      dataIndex: 'target',
      key: 'target',
      width: 200,
      ellipsis: true,
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      width: 100,
      render: (status: string) => getStatusTag(status)
    },
    {
      title: '进度',
      dataIndex: 'progress',
      key: 'progress',
      width: 150,
      render: (progress: number, record: ExecutionTask) => (
        <div>
          <Progress 
            percent={progress} 
            size="small" 
            strokeColor="#00ff00"
            status={record.status === 'failed' || record.status === 'timeout' ? 'exception' : 'active'}
          />
          {record.status === 'running' && record.estimated_remaining > 0 && (
            <div style={{ fontSize: '12px', color: '#666' }}>
              剩余: {formatTime(record.estimated_remaining)}
            </div>
          )}
        </div>
      )
    },
    {
      title: '结果/错误',
      key: 'results',
      width: 120,
      render: (_: any, record: ExecutionTask) => (
        <Space direction="vertical" size={0}>
          <Tag color="green">结果: {record.result_count}</Tag>
          {record.error_count > 0 && <Tag color="red">错误: {record.error_count}</Tag>}
        </Space>
      )
    },
    {
      title: '执行时间',
      dataIndex: 'elapsed_time',
      key: 'elapsed_time',
      width: 120,
      render: (time: number) => formatTime(time)
    },
    {
      title: '开始时间',
      dataIndex: 'start_time',
      key: 'start_time',
      width: 150,
      render: (time: string) => new Date(time).toLocaleString()
    },
    {
      title: '操作',
      key: 'actions',
      width: 200,
      render: (_: any, record: ExecutionTask) => (
        <Space>
          {record.status === 'running' && (
            <>
              <Tooltip title="暂停">
                <Button
                  size="small"
                  icon={<PauseCircleOutlined />}
                  onClick={() => handleTaskControl(record.id, 'pause')}
                />
              </Tooltip>
              <Tooltip title="停止">
                <Button
                  size="small"
                  danger
                  icon={<StopOutlined />}
                  onClick={() => handleTaskControl(record.id, 'stop')}
                />
              </Tooltip>
            </>
          )}
          {record.status === 'paused' && (
            <Tooltip title="恢复">
              <Button
                size="small"
                type="primary"
                icon={<PlayCircleOutlined />}
                onClick={() => handleTaskControl(record.id, 'resume')}
              />
            </Tooltip>
          )}
          <Tooltip title="查看详情">
            <Button
              size="small"
              icon={<EyeOutlined />}
              onClick={() => handleViewDetails(record)}
            />
          </Tooltip>
          {(record.status === 'completed' || record.status === 'failed') && record.result_count > 0 && (
            <Tooltip title="导出结果">
              <Button
                size="small"
                icon={<DownloadOutlined />}
                onClick={() => handleExportResults(record.id)}
              />
            </Tooltip>
          )}
          {record.status !== 'running' && (
            <Tooltip title="删除">
              <Button
                size="small"
                danger
                icon={<DeleteOutlined />}
                onClick={() => handleTaskControl(record.id, 'delete')}
              />
            </Tooltip>
          )}
        </Space>
      ),
    },
  ];

  return (
    <div style={{ padding: '24px', background: '#000', minHeight: '100vh' }}>
      {/* 统计信息 */}
      {stats && (
        <Row gutter={16} style={{ marginBottom: '24px' }}>
          <Col span={6}>
            <Card style={{ background: 'rgba(0, 0, 0, 0.8)', border: '1px solid #00ff00' }}>
              <Statistic
                title={<span style={{ color: '#00ff00' }}>总执行数</span>}
                value={stats.total_tasks}
                valueStyle={{ color: '#00ff00' }}
              />
            </Card>
          </Col>
          <Col span={6}>
            <Card style={{ background: 'rgba(0, 0, 0, 0.8)', border: '1px solid #00ff00' }}>
              <Statistic
                title={<span style={{ color: '#00ff00' }}>正在执行</span>}
                value={stats.running_tasks}
                valueStyle={{ color: '#1890ff' }}
              />
            </Card>
          </Col>
          <Col span={6}>
            <Card style={{ background: 'rgba(0, 0, 0, 0.8)', border: '1px solid #00ff00' }}>
              <Statistic
                title={<span style={{ color: '#00ff00' }}>成功率</span>}
                value={stats.success_rate}
                precision={1}
                suffix="%"
                valueStyle={{ color: '#52c41a' }}
              />
            </Card>
          </Col>
          <Col span={6}>
            <Card style={{ background: 'rgba(0, 0, 0, 0.8)', border: '1px solid #00ff00' }}>
              <Statistic
                title={<span style={{ color: '#00ff00' }}>平均执行时间</span>}
                value={Math.round(stats.average_execution_time / 60)}
                suffix="分钟"
                valueStyle={{ color: '#faad14' }}
              />
            </Card>
          </Col>
        </Row>
      )}

      <Card
        title={
          <Space>
            <span style={{ color: '#00ff00' }}>工具执行监控</span>
            <span style={{ color: '#666', fontSize: '14px' }}>({tasks.length})</span>
          </Space>
        }
        styles={{
          header: { background: 'rgba(0, 255, 0, 0.1)', borderBottom: '1px solid #00ff00' },
          body: { background: 'rgba(0, 0, 0, 0.8)', backdropFilter: 'blur(10px)' },
        }}
        style={{ background: 'rgba(0, 0, 0, 0.8)', border: '1px solid #00ff00' }}
        extra={
          <Space>
            <Button
              type={autoRefresh ? 'primary' : 'default'}
              onClick={() => setAutoRefresh(!autoRefresh)}
              style={autoRefresh ? { background: '#00ff00', borderColor: '#00ff00', color: '#000' } : { background: 'rgba(0, 255, 0, 0.1)', borderColor: '#00ff00', color: '#00ff00' }}
            >
              {autoRefresh ? '自动刷新中' : '手动刷新'}
            </Button>
            <Button
              icon={<ReloadOutlined />}
              onClick={() => { loadTasks(); loadStats(); }}
              style={{ background: 'rgba(0, 255, 0, 0.1)', borderColor: '#00ff00', color: '#00ff00' }}
            >
              刷新
            </Button>
            <Button
              icon={<SettingOutlined />}
              onClick={() => setConfigModalVisible(true)}
              style={{ background: 'rgba(0, 255, 0, 0.1)', borderColor: '#00ff00', color: '#00ff00' }}
            >
              监控设置
            </Button>
          </Space>
        }
      >
        <Table
          columns={columns}
          dataSource={tasks}
          rowKey="id"
          loading={loading}
          pagination={{
            defaultPageSize: 10,
            showSizeChanger: true,
            showQuickJumper: true,
            showTotal: (total) => `共 ${total} 个执行任务`,
          }}
          style={{ 
            background: 'transparent',
            color: '#00ff00'
          }}
        />
      </Card>

      {/* 任务详情弹窗 */}
      <Modal
        title={`执行详情: ${selectedTask?.tool_name}`}
        open={detailModalVisible}
        onCancel={() => {
          setDetailModalVisible(false);
          setSelectedTask(null);
        }}
        width={1000}
        footer={null}
        styles={{ body: { background: '#1a1a1a', color: '#00ff00' } }}
      >
        {selectedTask && (
          <div>
            <Row gutter={16} style={{ marginBottom: '16px' }}>
              <Col span={12}>
                <div>任务ID: {selectedTask.id}</div>
                <div>工具: {selectedTask.tool_name}</div>
                <div>目标: {selectedTask.target}</div>
                <div>状态: {getStatusTag(selectedTask.status)}</div>
              </Col>
              <Col span={12}>
                <div>进度: {selectedTask.progress}%</div>
                <div>执行时间: {formatTime(selectedTask.elapsed_time)}</div>
                <div>结果数量: {selectedTask.result_count}</div>
                <div>错误数量: {selectedTask.error_count}</div>
              </Col>
            </Row>

            {selectedTask.error_message && (
              <Alert
                type="error"
                message="执行错误"
                description={selectedTask.error_message}
                style={{ marginBottom: '16px' }}
              />
            )}

            {selectedTask.logs && selectedTask.logs.length > 0 && (
              <div>
                <Divider style={{ borderColor: '#333' }} />
                <h4 style={{ color: '#00ff00' }}>执行日志:</h4>
                <div style={{ 
                  maxHeight: '300px', 
                  overflow: 'auto', 
                  background: '#000', 
                  padding: '12px', 
                  border: '1px solid #333',
                  borderRadius: '4px'
                }}>
                  <Timeline>
                    {selectedTask.logs.map((log, index) => (
                      <Timeline.Item 
                        key={index}
                        color={logLevelMap[log.level as keyof typeof logLevelMap]?.color || 'blue'}
                      >
                        <div style={{ fontSize: '12px' }}>
                          <Tag color={logLevelMap[log.level as keyof typeof logLevelMap]?.color}>
                            {logLevelMap[log.level as keyof typeof logLevelMap]?.text || log.level}
                          </Tag>
                          <span style={{ color: '#666' }}>
                            {new Date(log.timestamp).toLocaleString()}
                          </span>
                        </div>
                        <div style={{ marginTop: '4px', color: '#00ff00' }}>
                          {log.message}
                        </div>
                        {log.details && (
                          <pre style={{ 
                            fontSize: '11px', 
                            color: '#888', 
                            marginTop: '4px',
                            whiteSpace: 'pre-wrap'
                          }}>
                            {JSON.stringify(log.details, null, 2)}
                          </pre>
                        )}
                      </Timeline.Item>
                    ))}
                  </Timeline>
                </div>
              </div>
            )}

            {selectedTask.results && selectedTask.results.length > 0 && (
              <div>
                <Divider style={{ borderColor: '#333' }} />
                <h4 style={{ color: '#00ff00' }}>执行结果:</h4>
                <div style={{ 
                  maxHeight: '300px', 
                  overflow: 'auto', 
                  background: '#000', 
                  padding: '12px', 
                  border: '1px solid #333',
                  borderRadius: '4px'
                }}>
                  <pre style={{ 
                    color: '#00ff00', 
                    fontSize: '12px', 
                    lineHeight: '1.4',
                    margin: 0 
                  }}>
                    {JSON.stringify(selectedTask.results, null, 2)}
                  </pre>
                </div>
              </div>
            )}
          </div>
        )}
      </Modal>

      {/* 监控设置弹窗 */}
      <Modal
        title="监控设置"
        open={configModalVisible}
        onCancel={() => setConfigModalVisible(false)}
        width={500}
        footer={null}
        styles={{ body: { background: '#1a1a1a', color: '#00ff00' } }}
      >
        <div>
          <h4 style={{ color: '#00ff00' }}>刷新设置</h4>
          <Space direction="vertical" style={{ width: '100%' }}>
            <div>
              <input 
                type="checkbox" 
                checked={autoRefresh} 
                onChange={(e) => setAutoRefresh(e.target.checked)}
                style={{ marginRight: '8px' }}
              />
              <span>启用自动刷新（3秒间隔）</span>
            </div>
            <Alert
              type="info"
              message="自动刷新仅在有运行中的任务时生效，以节省资源"
              style={{ marginTop: '16px' }}
            />
          </Space>
        </div>
      </Modal>
    </div>
  );
}
