'use client';

import React, { useState, useEffect } from 'react';
import { App, Card, Button, Progress, Space, Tag, Modal, Form, Input, Select, Row, Col, Statistic, Alert, Divider, Timeline, Table } from 'antd';
import { PlayCircleOutlined, PauseCircleOutlined, StopOutlined, ReloadOutlined, SettingOutlined, EyeOutlined, DownloadOutlined, DeleteOutlined } from '@ant-design/icons';
import apiService from '../../api/apiService';

const { TextArea } = Input;
const { Option } = Select;

interface ProjectTask {
  id: number;
  project_id: number;
  name: string;
  type: string;
  status: string;
  progress: number;
  priority: number;
  estimated_time?: number;
  elapsed_time?: number;
  remaining_time?: number;
  created_at: string;
  updated_at: string;
  results?: any;
  error_message?: string;
}

interface ProjectStats {
  total_tasks: number;
  completed_tasks: number;
  running_tasks: number;
  failed_tasks: number;
  total_assets: number;
  success_rate: number;
  average_task_time: number;
}

interface ProjectAdvancedControlsProps {
  projectId: string;
}

export default function ProjectAdvancedControls({ projectId }: ProjectAdvancedControlsProps) {
  const { message } = App.useApp();
  const [tasks, setTasks] = useState<ProjectTask[]>([]);
  const [stats, setStats] = useState<ProjectStats | null>(null);
  const [loading, setLoading] = useState(false);
  const [controlLoading, setControlLoading] = useState(false);
  const [configModalVisible, setConfigModalVisible] = useState(false);
  const [taskModalVisible, setTaskModalVisible] = useState(false);
  const [selectedTask, setSelectedTask] = useState<ProjectTask | null>(null);
  const [form] = Form.useForm();

  const taskStatuses = [
    { value: 'pending', label: '等待中', color: 'default' },
    { value: 'running', label: '执行中', color: 'processing' },
    { value: 'paused', label: '已暂停', color: 'warning' },
    { value: 'completed', label: '已完成', color: 'success' },
    { value: 'failed', label: '失败', color: 'error' },
    { value: 'cancelled', label: '已取消', color: 'default' }
  ];

  const taskTypes = [
    { value: 'info-gathering', label: '信息收集' },
    { value: 'port-scan', label: '端口扫描' },
    { value: 'vulnerability-scan', label: '漏洞扫描' },
    { value: 'fingerprint-scan', label: '指纹识别' },
    { value: 'subdomain-collection', label: '子域名收集' },
    { value: 'url-detection', label: 'URL探测' }
  ];

  const loadTasks = async () => {
    setLoading(true);
    try {
      const response = await apiService.projects.getTasks(projectId);
      if (response.data && response.data.success) {
        setTasks(response.data.data || []);
      } else {
        console.error('项目任务API返回错误:', response);
        setTasks([]);
      }
    } catch (error) {
      console.error('加载项目任务失败:', error);
      setTasks([]);
    } finally {
      setLoading(false);
    }
  };

  const loadStats = async () => {
    try {
      const response = await apiService.projects.getStats(projectId);
      if (response.data && response.data.success) {
        setStats(response.data.data);
      } else {
        console.error('项目统计API返回错误:', response);
        setStats(null);
      }
    } catch (error) {
      console.error('加载项目统计失败:', error);
      setStats(null);
    }
  };

  useEffect(() => {
    loadTasks();
    loadStats();
    
    // 每10秒刷新正在运行的任务
    const interval = setInterval(() => {
      const runningTasks = tasks.filter(t => t.status === 'running');
      if (runningTasks.length > 0) {
        loadTasks();
        loadStats();
      }
    }, 10000);
    
    return () => clearInterval(interval);
  }, [projectId]);

  const handleTaskControl = async (taskId: number, action: string) => {
    setControlLoading(true);
    try {
      let response;
      switch (action) {
        case 'start':
          response = await apiService.projects.startTask(projectId, taskId.toString());
          break;
        case 'pause':
          response = await apiService.projects.pauseTask(projectId, taskId.toString());
          break;
        case 'resume':
          response = await apiService.projects.resumeTask(projectId, taskId.toString());
          break;
        case 'stop':
          response = await apiService.projects.stopTask(projectId, taskId.toString());
          break;
        case 'cancel':
          response = await apiService.projects.cancelTask(projectId, taskId.toString());
          break;
        case 'delete':
          response = await apiService.projects.deleteTask(projectId, taskId.toString());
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
    } finally {
      setControlLoading(false);
    }
  };

  const handleProjectControl = async (action: string) => {
    setControlLoading(true);
    try {
      let response;
      switch (action) {
        case 'pause-all':
          // 暂停项目的利用链执行进度
          response = await apiService.projects.pause(projectId);
          break;
        case 'resume-all':
          // 恢复项目的利用链执行进度
          response = await apiService.projects.resume(projectId);
          break;
        case 'stop-all':
          // 停止项目的所有利用链任务
          response = await apiService.projects.stopAllTasks(projectId);
          break;
        case 'restart-failed':
          // 重启失败的利用链任务
          response = await apiService.projects.restartFailedTasks(projectId);
          break;
        default:
          throw new Error('未知操作');
      }

      if (response.data && response.data.success) {
        const actionTexts = {
          'pause-all': '暂停攻击链执行',
          'resume-all': '恢复攻击链执行', 
          'stop-all': '停止所有任务',
          'restart-failed': '重启失败任务'
        };
        message.success(`${actionTexts[action as keyof typeof actionTexts]}成功`);
        loadTasks();
        loadStats();
      } else {
        message.error(`操作失败: ${response.data?.message || '未知错误'}`);
      }
    } catch (error) {
      console.error(`攻击链控制操作失败:`, error);
      message.error(`操作失败，请检查网络连接`);
    } finally {
      setControlLoading(false);
    }
  };

  const handleViewTaskDetails = (task: ProjectTask) => {
    setSelectedTask(task);
    setTaskModalVisible(true);
  };

  const handleExportResults = async () => {
    try {
      const response = await apiService.projects.exportResults(projectId);
      if (response.data) {
        const blob = new Blob([JSON.stringify(response.data, null, 2)], { type: 'application/json' });
        const url = window.URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `project_${projectId}_results_${new Date().toISOString().split('T')[0]}.json`;
        a.click();
        window.URL.revokeObjectURL(url);
        message.success('项目结果导出成功');
      }
    } catch (error) {
      console.error('导出项目结果失败:', error);
      message.error('导出项目结果失败，请检查网络连接');
    }
  };

  const getStatusTag = (status: string) => {
    const statusInfo = taskStatuses.find(s => s.value === status);
    return <Tag color={statusInfo?.color}>{statusInfo?.label || status}</Tag>;
  };

  const getTypeLabel = (type: string) => {
    const typeInfo = taskTypes.find(t => t.value === type);
    return typeInfo?.label || type;
  };

  const calculateOverallProgress = () => {
    if (tasks.length === 0) return 0;
    const totalProgress = tasks.reduce((sum, task) => sum + task.progress, 0);
    return Math.round(totalProgress / tasks.length);
  };

  const getEstimatedRemainingTime = () => {
    const runningTasks = tasks.filter(t => t.status === 'running');
    if (runningTasks.length === 0) return 0;
    
    const totalRemaining = runningTasks.reduce((sum, task) => {
      if (task.remaining_time) return sum + task.remaining_time;
      if (task.estimated_time && task.elapsed_time) {
        return sum + Math.max(0, task.estimated_time - task.elapsed_time);
      }
      return sum;
    }, 0);
    
    return Math.round(totalRemaining / 60); // 转换为分钟
  };

  const columns = [
    {
      title: '任务名称',
      dataIndex: 'name',
      key: 'name',
      width: 200,
      ellipsis: true,
    },
    {
      title: '类型',
      dataIndex: 'type',
      key: 'type',
      width: 120,
      render: (type: string) => <Tag color="blue">{getTypeLabel(type)}</Tag>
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
      width: 120,
      render: (progress: number, record: ProjectTask) => (
        <div>
          <Progress 
            percent={progress} 
            size="small" 
            strokeColor="#00ff00"
            status={record.status === 'failed' ? 'exception' : 'active'}
          />
          {record.remaining_time && record.remaining_time > 0 && (
            <div style={{ fontSize: '12px', color: '#666' }}>
              剩余: {Math.round(record.remaining_time / 60)}分钟
            </div>
          )}
        </div>
      )
    },
    {
      title: '优先级',
      dataIndex: 'priority',
      key: 'priority',
      width: 80,
      render: (priority: number) => {
        const colors = { 1: 'red', 2: 'orange', 3: 'blue', 4: 'green', 5: 'gray' };
        const labels = { 1: '最高', 2: '高', 3: '中', 4: '低', 5: '最低' };
        return <Tag color={colors[priority as keyof typeof colors]}>{labels[priority as keyof typeof labels]}</Tag>;
      }
    },
    {
      title: '创建时间',
      dataIndex: 'created_at',
      key: 'created_at',
      width: 120,
    },
    {
      title: '操作',
      key: 'actions',
      width: 200,
      render: (_: any, record: ProjectTask) => (
        <Space>
          {record.status === 'pending' && (
            <Button
              size="small"
              type="primary"
              icon={<PlayCircleOutlined />}
              onClick={() => handleTaskControl(record.id, 'start')}
              loading={controlLoading}
            />
          )}
          {record.status === 'running' && (
            <>
              <Button
                size="small"
                icon={<PauseCircleOutlined />}
                onClick={() => handleTaskControl(record.id, 'pause')}
                loading={controlLoading}
              />
              <Button
                size="small"
                danger
                icon={<StopOutlined />}
                onClick={() => handleTaskControl(record.id, 'stop')}
                loading={controlLoading}
              />
            </>
          )}
          {record.status === 'paused' && (
            <Button
              size="small"
              type="primary"
              icon={<PlayCircleOutlined />}
              onClick={() => handleTaskControl(record.id, 'resume')}
              loading={controlLoading}
            />
          )}
          <Button
            size="small"
            icon={<EyeOutlined />}
            onClick={() => handleViewTaskDetails(record)}
          />
          {record.status !== 'running' && (
            <Button
              size="small"
              danger
              icon={<DeleteOutlined />}
              onClick={() => handleTaskControl(record.id, 'delete')}
              loading={controlLoading}
            />
          )}
        </Space>
      ),
    },
  ];

  return (
    <div style={{ padding: '24px' }}>
      {/* 项目统计 */}
      {stats && (
        <Row gutter={16} style={{ marginBottom: '24px' }}>
          <Col span={6}>
            <Card style={{ background: 'rgba(0, 0, 0, 0.8)', border: '1px solid #00ff00' }}>
              <Statistic
                title={<span style={{ color: '#00ff00' }}>总任务数</span>}
                value={stats.total_tasks}
                valueStyle={{ color: '#00ff00' }}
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
                valueStyle={{ color: '#00ff00' }}
              />
            </Card>
          </Col>
          <Col span={6}>
            <Card style={{ background: 'rgba(0, 0, 0, 0.8)', border: '1px solid #00ff00' }}>
              <Statistic
                title={<span style={{ color: '#00ff00' }}>总资产数</span>}
                value={stats.total_assets}
                valueStyle={{ color: '#00ff00' }}
              />
            </Card>
          </Col>
          <Col span={6}>
            <Card style={{ background: 'rgba(0, 0, 0, 0.8)', border: '1px solid #00ff00' }}>
              <Statistic
                title={<span style={{ color: '#00ff00' }}>平均任务时间</span>}
                value={Math.round(stats.average_task_time / 60)}
                suffix="分钟"
                valueStyle={{ color: '#00ff00' }}
              />
            </Card>
          </Col>
        </Row>
      )}

      {/* 项目整体进度 */}
      <Card
        title={<span style={{ color: '#00ff00' }}>项目整体进度</span>}
        style={{ marginBottom: '24px', background: 'rgba(0, 0, 0, 0.8)', border: '1px solid #00ff00' }}
        styles={{
          header: { background: 'rgba(0, 255, 0, 0.1)', borderBottom: '1px solid #00ff00' },
          body: { background: 'rgba(0, 0, 0, 0.8)' },
        }}
        extra={
          <Space>
            <span style={{ color: '#666' }}>预计剩余: {getEstimatedRemainingTime()}分钟</span>
            <Button icon={<ReloadOutlined />} onClick={() => { loadTasks(); loadStats(); }} />
          </Space>
        }
      >
        <Progress 
          percent={calculateOverallProgress()} 
          strokeColor="#00ff00"
          style={{ marginBottom: '16px' }}
        />
        
        <Row gutter={16}>
          <Col span={12}>
            <Space>
              <Button 
                type="primary" 
                icon={<PlayCircleOutlined />}
                onClick={() => handleProjectControl('resume-all')}
                loading={controlLoading}
                style={{ background: '#00ff00', borderColor: '#00ff00', color: '#000' }}
              >
                恢复利用链
              </Button>
              <Button 
                icon={<PauseCircleOutlined />}
                onClick={() => handleProjectControl('pause-all')}
                loading={controlLoading}
                style={{ background: 'rgba(0, 255, 0, 0.1)', borderColor: '#00ff00', color: '#00ff00' }}
              >
                暂停利用链
              </Button>
              <Button 
                danger
                icon={<StopOutlined />}
                onClick={() => handleProjectControl('stop-all')}
                loading={controlLoading}
              >
                全部停止
              </Button>
            </Space>
          </Col>
          <Col span={12} style={{ textAlign: 'right' }}>
            <Space>
              <Button 
                icon={<ReloadOutlined />}
                onClick={() => handleProjectControl('restart-failed')}
                loading={controlLoading}
                style={{ background: 'rgba(0, 255, 0, 0.1)', borderColor: '#00ff00', color: '#00ff00' }}
              >
                重启失败任务
              </Button>
              <Button 
                icon={<DownloadOutlined />}
                onClick={handleExportResults}
                style={{ background: 'rgba(0, 255, 0, 0.1)', borderColor: '#00ff00', color: '#00ff00' }}
              >
                导出结果
              </Button>
              <Button 
                icon={<SettingOutlined />}
                onClick={() => setConfigModalVisible(true)}
                style={{ background: 'rgba(0, 255, 0, 0.1)', borderColor: '#00ff00', color: '#00ff00' }}
              >
                项目配置
              </Button>
            </Space>
          </Col>
        </Row>
      </Card>

      {/* 任务列表 */}
      <Card
        title={
          <Space>
            <span style={{ color: '#00ff00' }}>任务管理</span>
            <span style={{ color: '#666', fontSize: '14px' }}>({tasks.length})</span>
          </Space>
        }
        styles={{
          header: { background: 'rgba(0, 255, 0, 0.1)', borderBottom: '1px solid #00ff00' },
          body: { background: 'rgba(0, 0, 0, 0.8)', backdropFilter: 'blur(10px)' },
        }}
        style={{ background: 'rgba(0, 0, 0, 0.8)', border: '1px solid #00ff00' }}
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
            showTotal: (total) => `共 ${total} 个任务`,
          }}
          style={{ 
            background: 'transparent',
            color: '#00ff00'
          }}
        />
      </Card>

      {/* 任务详情弹窗 */}
      <Modal
        title={`任务详情: ${selectedTask?.name}`}
        open={taskModalVisible}
        onCancel={() => {
          setTaskModalVisible(false);
          setSelectedTask(null);
        }}
        width={800}
        footer={null}
        styles={{ body: { background: '#1a1a1a', color: '#00ff00' } }}
      >
        {selectedTask && (
          <div>
            <Row gutter={16} style={{ marginBottom: '16px' }}>
              <Col span={12}>
                <div>任务ID: {selectedTask.id}</div>
                <div>类型: {getTypeLabel(selectedTask.type)}</div>
                <div>状态: {getStatusTag(selectedTask.status)}</div>
              </Col>
              <Col span={12}>
                <div>进度: {selectedTask.progress}%</div>
                <div>优先级: {selectedTask.priority}</div>
                <div>创建时间: {selectedTask.created_at}</div>
              </Col>
            </Row>
            
            {selectedTask.estimated_time && (
              <Row gutter={16} style={{ marginBottom: '16px' }}>
                <Col span={8}>
                  <div>预计时间: {Math.round(selectedTask.estimated_time / 60)}分钟</div>
                </Col>
                <Col span={8}>
                  <div>已用时间: {Math.round((selectedTask.elapsed_time || 0) / 60)}分钟</div>
                </Col>
                <Col span={8}>
                  <div>剩余时间: {Math.round((selectedTask.remaining_time || 0) / 60)}分钟</div>
                </Col>
              </Row>
            )}
            
            {selectedTask.error_message && (
              <Alert
                type="error"
                message="任务错误"
                description={selectedTask.error_message}
                style={{ marginBottom: '16px' }}
              />
            )}
            
            {selectedTask.results && (
              <div>
                <Divider style={{ borderColor: '#333' }} />
                <h4 style={{ color: '#00ff00' }}>任务结果:</h4>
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

      {/* 项目配置弹窗 */}
      <Modal
        title="项目配置"
        open={configModalVisible}
        onCancel={() => setConfigModalVisible(false)}
        width={600}
        footer={null}
        styles={{ body: { background: '#1a1a1a', color: '#00ff00' } }}
      >
        <Form
          form={form}
          layout="vertical"
          onFinish={async (values) => {
            try {
              const response = await apiService.projects.updateConfig(projectId, values);
              if (response.data && response.data.success) {
                message.success('项目配置更新成功');
                setConfigModalVisible(false);
              } else {
                message.error('项目配置更新失败');
              }
            } catch (error) {
              console.error('更新项目配置失败:', error);
              message.error('更新项目配置失败，请检查网络连接');
            }
          }}
        >
          <Form.Item
            name="concurrent_limit"
            label={<span style={{ color: '#00ff00' }}>并发限制</span>}
            initialValue={10}
          >
            <Input placeholder="1-50" style={{ width: '100%' }} />
          </Form.Item>
          
          <Form.Item
            name="timeout"
            label={<span style={{ color: '#00ff00' }}>超时时间（秒）</span>}
            initialValue={300}
          >
            <Input placeholder="30-3600" style={{ width: '100%' }} />
          </Form.Item>
          
          <Form.Item
            name="retry_count"
            label={<span style={{ color: '#00ff00' }}>重试次数</span>}
            initialValue={3}
          >
            <Input placeholder="0-10" style={{ width: '100%' }} />
          </Form.Item>
          
          <Form.Item
            name="auto_restart_failed"
            label={<span style={{ color: '#00ff00' }}>自动重启失败任务</span>}
            valuePropName="checked"
          >
            <input type="checkbox" />
          </Form.Item>
          
          <Form.Item style={{ marginBottom: 0, textAlign: 'right' }}>
            <Space>
              <Button onClick={() => setConfigModalVisible(false)}>
                取消
              </Button>
              <Button 
                type="primary" 
                htmlType="submit"
                style={{ background: '#00ff00', borderColor: '#00ff00', color: '#000' }}
              >
                保存配置
              </Button>
            </Space>
          </Form.Item>
        </Form>
      </Modal>
    </div>
  );
}
