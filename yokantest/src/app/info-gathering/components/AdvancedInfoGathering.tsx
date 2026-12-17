'use client';

import React, { useState, useEffect } from 'react';
import { App, Card, Form, Input, Button, Select, Table, Modal, Row, Col, Steps, Progress, Space, Tag, Tooltip, Divider, List, Alert } from 'antd';
import { PlayCircleOutlined, PauseCircleOutlined, StopOutlined, EyeOutlined, DownloadOutlined, ReloadOutlined, SettingOutlined } from '@ant-design/icons';
import { useLanguage } from '../../../contexts/LanguageContext';
import apiService from '../../api/apiService';

const { TextArea } = Input;
const { Option } = Select;
const { Step } = Steps;

interface GatheringTask {
  id: number;
  name: string;
  targets: string[];
  exploit_chain_id: number;
  status: string;
  progress: number;
  current_step: number;
  total_steps: number;
  results: GatheringResult[];
  created_at: string;
  updated_at: string;
  estimated_time?: number;
  elapsed_time?: number;
}

interface GatheringResult {
  step_name: string;
  status: string;
  result_count: number;
  data: any;
  error_message?: string;
}

interface ExploitChain {
  id: number;
  name: string;
  description: string;
  steps: ChainStep[];
}

interface ChainStep {
  id: number;
  name: string;
  tool_type: string;
  order: number;
  config: any;
}

export default function AdvancedInfoGathering() {
  const { message } = App.useApp();
  const { t } = useLanguage();
  const [form] = Form.useForm();
  
  const [tasks, setTasks] = useState<GatheringTask[]>([]);
  const [exploitChains, setExploitChains] = useState<ExploitChain[]>([]);
  const [loading, setLoading] = useState(false);
  const [modalVisible, setModalVisible] = useState(false);
  const [resultModalVisible, setResultModalVisible] = useState(false);
  const [selectedTask, setSelectedTask] = useState<GatheringTask | null>(null);
  const [monitoringTask, setMonitoringTask] = useState<number | null>(null);

  const taskStatuses = [
    { value: 'pending', label: '等待中', color: 'default' },
    { value: 'running', label: '执行中', color: 'processing' },
    { value: 'paused', label: '已暂停', color: 'warning' },
    { value: 'completed', label: '已完成', color: 'success' },
    { value: 'failed', label: '失败', color: 'error' },
    { value: 'cancelled', label: '已取消', color: 'default' }
  ];

  const showExampleTasks = () => {
    const exampleTasks: GatheringTask[] = [
      {
        id: 0,
        name: '示例任务 - 全量信息收集',
        targets: ['example.com'],
        exploit_chain_id: 1,
        status: 'completed',
        progress: 100,
        current_step: 6,
        total_steps: 6,
        results: [
          { step_name: '目标分类', status: 'completed', result_count: 1, data: {} },
          { step_name: 'ICP查询', status: 'completed', result_count: 1, data: {} },
          { step_name: '子域名收集', status: 'completed', result_count: 15, data: {} },
          { step_name: '域名解析', status: 'completed', result_count: 12, data: {} },
          { step_name: '端口扫描', status: 'completed', result_count: 45, data: {} },
          { step_name: 'URL构建', status: 'completed', result_count: 23, data: {} }
        ],
        created_at: new Date().toISOString().split('T')[0],
        updated_at: new Date().toISOString().split('T')[0],
        estimated_time: 1800,
        elapsed_time: 1650
      }
    ];
    setTasks(exampleTasks);
    message.info('显示示例信息收集任务，点击"新建任务"开始创建真实任务');
  };

  const loadTasks = async () => {
    setLoading(true);
    try {
      const response = await apiService.infoGathering.getTasks();
      if (response.data && response.data.success) {
        const backendTasks = response.data.data || [];
        setTasks(backendTasks);
        if (backendTasks.length > 0) {
          console.log('从后端加载了真实信息收集任务数据');
        }
      } else {
        console.error('信息收集任务列表API返回错误:', response);
        showExampleTasks();
      }
    } catch (error) {
      console.error('加载信息收集任务失败:', error);
      showExampleTasks();
    } finally {
      setLoading(false);
    }
  };

  const loadExploitChains = async () => {
    try {
      const response = await apiService.exploitChains.getAll();
      if (response.data && response.data.success) {
        setExploitChains(response.data.data || []);
      } else {
        console.error('利用链列表API返回错误:', response);
        setExploitChains([]);
      }
    } catch (error) {
      console.error('加载利用链失败:', error);
      setExploitChains([]);
    }
  };

  useEffect(() => {
    loadTasks();
    loadExploitChains();
    
    // 每5秒刷新正在运行的任务
    const interval = setInterval(() => {
      const runningTasks = tasks.filter(t => t.status === 'running');
      if (runningTasks.length > 0) {
        loadTasks();
      }
    }, 5000);
    
    return () => clearInterval(interval);
  }, []);

  const handleCreateTask = async (values: any) => {
    try {
      const taskData = {
        name: values.name,
        targets: values.targets.split('\n').filter((t: string) => t.trim()),
        exploit_chain_id: values.exploit_chain_id,
        config: {
          concurrent_limit: values.concurrent_limit || 10,
          timeout: values.timeout || 300,
          enable_passive_scan: values.enable_passive_scan || false,
          save_raw_results: values.save_raw_results || true
        }
      };

      const response = await apiService.infoGathering.createTask(taskData);
      if (response.data && response.data.success) {
        message.success('信息收集任务创建成功');
        loadTasks();
        setModalVisible(false);
        form.resetFields();
      } else {
        message.error(`创建任务失败: ${response.data?.message || '未知错误'}`);
      }
    } catch (error) {
      console.error('创建信息收集任务失败:', error);
      message.error('创建任务失败，请检查网络连接');
    }
  };

  const handleControlTask = async (taskId: number, action: string) => {
    try {
      let response;
      switch (action) {
        case 'start':
          response = await apiService.infoGathering.startTask(taskId.toString());
          break;
        case 'pause':
          response = await apiService.infoGathering.pauseTask(taskId.toString());
          break;
        case 'resume':
          response = await apiService.infoGathering.resumeTask(taskId.toString());
          break;
        case 'stop':
          response = await apiService.infoGathering.stopTask(taskId.toString());
          break;
        case 'delete':
          response = await apiService.infoGathering.deleteTask(taskId.toString());
          break;
        default:
          throw new Error('未知操作');
      }

      if (response.data && response.data.success) {
        message.success(`任务${action}成功`);
        loadTasks();
        if (action === 'start') {
          setMonitoringTask(taskId);
        }
      } else {
        message.error(`任务${action}失败: ${response.data?.message || '未知错误'}`);
      }
    } catch (error) {
      console.error(`任务${action}失败:`, error);
      message.error(`任务${action}失败，请检查网络连接`);
    }
  };

  const handleViewResults = async (task: GatheringTask) => {
    try {
      const response = await apiService.infoGathering.getTaskResults(task.id.toString());
      if (response.data && response.data.success) {
        setSelectedTask({ ...task, results: response.data.data || [] });
        setResultModalVisible(true);
      } else {
        message.error('获取任务结果失败');
      }
    } catch (error) {
      console.error('获取任务结果失败:', error);
      message.error('获取任务结果失败，请检查网络连接');
    }
  };

  const handleExportResults = async (taskId: number) => {
    try {
      const response = await apiService.infoGathering.exportResults(taskId.toString());
      if (response.data) {
        const blob = new Blob([JSON.stringify(response.data, null, 2)], { type: 'application/json' });
        const url = window.URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `info_gathering_results_${taskId}_${new Date().toISOString().split('T')[0]}.json`;
        a.click();
        window.URL.revokeObjectURL(url);
        message.success('结果导出成功');
      }
    } catch (error) {
      console.error('导出结果失败:', error);
      message.error('导出结果失败，请检查网络连接');
    }
  };

  const getStatusInfo = (status: string) => {
    return taskStatuses.find(s => s.value === status) || { label: status, color: 'default' };
  };

  const renderTaskProgress = (task: GatheringTask) => {
    if (!task.results || task.results.length === 0) {
      return <Progress percent={task.progress} size="small" strokeColor="var(--primary)" />;
    }

    return (
      <div>
        <Progress percent={task.progress} size="small" strokeColor="var(--primary)" />
        <div style={{ marginTop: '8px', fontSize: '12px', color: '#666' }}>
          步骤 {task.current_step}/{task.total_steps}
          {task.estimated_time && task.elapsed_time && (
            <span style={{ marginLeft: '8px' }}>
              预计剩余: {Math.max(0, task.estimated_time - task.elapsed_time)}秒
            </span>
          )}
        </div>
      </div>
    );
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
      title: '目标数量',
      dataIndex: 'targets',
      key: 'targets',
      width: 100,
      render: (targets: string[]) => <Tag color="blue">{targets?.length || 0}</Tag>
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      width: 100,
      render: (status: string) => {
        const statusInfo = getStatusInfo(status);
        return <Tag color={statusInfo.color}>{statusInfo.label}</Tag>;
      }
    },
    {
      title: '进度',
      key: 'progress',
      width: 200,
      render: (_: any, record: GatheringTask) => renderTaskProgress(record)
    },
    {
      title: '结果数量',
      key: 'result_count',
      width: 100,
      render: (_: any, record: GatheringTask) => {
        const totalResults = record.results?.reduce((sum, r) => sum + r.result_count, 0) || 0;
        return <Tag color={totalResults > 0 ? 'green' : 'default'}>{totalResults}</Tag>;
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
      width: 250,
      render: (_: any, record: GatheringTask) => (
        <Space>
          {record.status === 'pending' && (
            <Tooltip title="启动任务">
              <Button
                size="small"
                type="primary"
                icon={<PlayCircleOutlined />}
                onClick={() => handleControlTask(record.id, 'start')}
              />
            </Tooltip>
          )}
          {record.status === 'running' && (
            <>
              <Tooltip title="暂停任务">
                <Button
                  size="small"
                  icon={<PauseCircleOutlined />}
                  onClick={() => handleControlTask(record.id, 'pause')}
                />
              </Tooltip>
              <Tooltip title="停止任务">
                <Button
                  size="small"
                  danger
                  icon={<StopOutlined />}
                  onClick={() => handleControlTask(record.id, 'stop')}
                />
              </Tooltip>
            </>
          )}
          {record.status === 'paused' && (
            <Tooltip title="恢复任务">
              <Button
                size="small"
                type="primary"
                icon={<PlayCircleOutlined />}
                onClick={() => handleControlTask(record.id, 'resume')}
              />
            </Tooltip>
          )}
          {(record.status === 'completed' || record.status === 'failed') && (
            <>
              <Tooltip title="查看结果">
                <Button
                  size="small"
                  icon={<EyeOutlined />}
                  onClick={() => handleViewResults(record)}
                />
              </Tooltip>
              <Tooltip title="导出结果">
                <Button
                  size="small"
                  icon={<DownloadOutlined />}
                  onClick={() => handleExportResults(record.id)}
                />
              </Tooltip>
            </>
          )}
          {record.status !== 'running' && (
            <Tooltip title="刷新状态">
              <Button
                size="small"
                icon={<ReloadOutlined />}
                onClick={() => loadTasks()}
              />
            </Tooltip>
          )}
        </Space>
      ),
    },
  ];

  return (
    <div style={{ padding: '24px', background: '#000', minHeight: '100vh' }}>
      <div style={{ marginBottom: '24px' }}>
        <Row justify="space-between" align="middle">
          <Col>
            <h1 style={{ color: 'var(--primary)', margin: 0 }}>高级信息收集</h1>
          </Col>
          <Col>
            <Space>
              <Button
                icon={<ReloadOutlined />}
                onClick={loadTasks}
                style={{ background: 'rgba(var(--primary-rgb), 0.1)', borderColor: 'var(--primary)', color: 'var(--primary)' }}
              >
                刷新
              </Button>
              <Button
                type="primary"
                icon={<PlayCircleOutlined />}
                onClick={() => {
                  form.resetFields();
                  setModalVisible(true);
                }}
                className="tool-page-primary-btn"
              >
                新建收集任务
              </Button>
            </Space>
          </Col>
        </Row>
      </div>

      {monitoringTask && (
        <Alert
          type="info"
          message={`正在监控任务 ID: ${monitoringTask}`}
          description="任务状态将自动更新，您可以随时查看进度"
          closable
          onClose={() => setMonitoringTask(null)}
          style={{ marginBottom: '16px' }}
        />
      )}

      <Card
        title={
          <Space>
            <span style={{ color: 'var(--primary)' }}>信息收集任务</span>
            <span style={{ color: '#666', fontSize: '14px' }}>({tasks.length})</span>
          </Space>
        }
        styles={{
          header: { background: 'rgba(var(--primary-rgb), 0.1)', borderBottom: '1px solid var(--primary)' },
          body: { background: 'var(--card-bg)', backdropFilter: 'blur(10px)' },
        }}
        style={{ background: 'var(--card-bg)', border: '1px solid var(--primary)' }}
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
            showTotal: (total) => `共 ${total} 个信息收集任务`,
          }}
          style={{ 
            background: 'transparent',
            color: 'var(--primary)'
          }}
        />
      </Card>

      {/* 新建任务弹窗 */}
      <Modal
        title="新建信息收集任务"
        open={modalVisible}
        onCancel={() => {
          setModalVisible(false);
          form.resetFields();
        }}
        width={800}
        footer={null}
        styles={{ body: { background: 'var(--card-bg)', color: 'var(--primary)' } }}
      >
        <Form
          form={form}
          layout="vertical"
          onFinish={handleCreateTask}
        >
          <Row gutter={16}>
            <Col span={12}>
              <Form.Item
                name="name"
                label={<span style={{ color: 'var(--primary)' }}>任务名称</span>}
                rules={[{ required: true, message: '请输入任务名称' }]}
              >
                <Input placeholder="请输入任务名称" />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item
                name="exploit_chain_id"
                label={<span style={{ color: 'var(--primary)' }}>利用链</span>}
                rules={[{ required: true, message: '请选择利用链' }]}
              >
                <Select placeholder="请选择利用链">
                  {exploitChains.map(chain => (
                    <Option key={chain.id} value={chain.id}>
                      <div>
                        <div>{chain.name}</div>
                        <div style={{ fontSize: '12px', color: '#666' }}>{chain.description}</div>
                      </div>
                    </Option>
                  ))}
                </Select>
              </Form.Item>
            </Col>
          </Row>

          <Form.Item
            name="targets"
            label={<span style={{ color: 'var(--primary)' }}>目标列表</span>}
            rules={[{ required: true, message: '请输入目标列表' }]}
          >
            <TextArea 
              rows={6} 
              placeholder="请输入目标列表（每行一个目标）&#10;支持域名、IP、URL、企业名称等"
            />
          </Form.Item>

          <Row gutter={16}>
            <Col span={8}>
              <Form.Item
                name="concurrent_limit"
                label={<span style={{ color: 'var(--primary)' }}>并发限制</span>}
                initialValue={10}
              >
                <Input placeholder="1-50" style={{ width: '100%' }} />
              </Form.Item>
            </Col>
            <Col span={8}>
              <Form.Item
                name="timeout"
                label={<span style={{ color: 'var(--primary)' }}>超时时间（秒）</span>}
                initialValue={300}
              >
                <Input placeholder="30-3600" style={{ width: '100%' }} />
              </Form.Item>
            </Col>
            <Col span={8}>
              <Form.Item
                name="enable_passive_scan"
                label={<span style={{ color: 'var(--primary)' }}>启用被动扫描</span>}
                valuePropName="checked"
              >
                <input type="checkbox" />
              </Form.Item>
            </Col>
          </Row>

          <Form.Item
            name="save_raw_results"
            label={<span style={{ color: 'var(--primary)' }}>保存原始结果</span>}
            valuePropName="checked"
            initialValue={true}
          >
            <input type="checkbox" />
          </Form.Item>

          <Form.Item style={{ marginBottom: 0, textAlign: 'right' }}>
            <Space>
              <Button onClick={() => {
                setModalVisible(false);
                form.resetFields();
              }}>
                取消
              </Button>
              <Button 
                type="primary" 
                htmlType="submit"
                icon={<PlayCircleOutlined />}
                className="tool-page-primary-btn"
              >
                创建并启动
              </Button>
            </Space>
          </Form.Item>
        </Form>
      </Modal>

      {/* 结果查看弹窗 */}
      <Modal
        title={`任务结果: ${selectedTask?.name}`}
        open={resultModalVisible}
        onCancel={() => {
          setResultModalVisible(false);
          setSelectedTask(null);
        }}
        width={1000}
        footer={null}
        styles={{ body: { background: 'var(--card-bg)', color: 'var(--primary)' } }}
      >
        {selectedTask && (
          <div>
            <div style={{ marginBottom: '16px' }}>
              <Row gutter={16}>
                <Col span={12}>
                  <div>状态: {getStatusInfo(selectedTask.status).label}</div>
                  <div>进度: {selectedTask.progress}%</div>
                </Col>
                <Col span={12}>
                  <div>目标数量: {selectedTask.targets.length}</div>
                  <div>步骤: {selectedTask.current_step}/{selectedTask.total_steps}</div>
                </Col>
              </Row>
            </div>
            
            <Divider style={{ borderColor: '#333' }} />
            
            <Steps
              current={selectedTask.current_step - 1}
              size="small"
              direction="vertical"
            >
              {selectedTask.results?.map((result, index) => (
                <Step
                  key={index}
                  title={result.step_name}
                  description={
                    <div>
                      <div>状态: <Tag color={result.status === 'completed' ? 'success' : result.status === 'failed' ? 'error' : 'processing'}>{result.status}</Tag></div>
                      <div>结果数量: {result.result_count}</div>
                      {result.error_message && (
                        <div className="danger-text">错误: {result.error_message}</div>
                      )}
                    </div>
                  }
                  status={result.status === 'completed' ? 'finish' : result.status === 'failed' ? 'error' : 'process'}
                />
              ))}
            </Steps>
          </div>
        )}
      </Modal>
    </div>
  );
}
