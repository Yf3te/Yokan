'use client';

import React, { useState, useEffect } from 'react';
import { App, Card, Form, Input, Button, Table, Modal, Row, Col, Space, Tag, Tooltip, Popconfirm, Select, Progress } from 'antd';
import { PlusOutlined, DeleteOutlined, EditOutlined, PlayCircleOutlined, StopOutlined, EyeOutlined } from '@ant-design/icons';
import { useLanguage } from '../../../contexts/LanguageContext';
import apiService from '../../api/apiService';

const { TextArea } = Input;
const { Option } = Select;

interface CollectionTask {
  id: number;
  name: string;
  type: string;
  target: string;
  status: string;
  progress: number;
  result_count: number;
  created_at: string;
  updated_at: string;
  results?: any[];
}

export default function OtherCollectionTools() {
  const { message } = App.useApp();
  const { t } = useLanguage();
  const [form] = Form.useForm();
  
  const [tasks, setTasks] = useState<CollectionTask[]>([]);
  const [loading, setLoading] = useState(false);
  const [executeLoading, setExecuteLoading] = useState(false);
  const [modalVisible, setModalVisible] = useState(false);
  const [resultModalVisible, setResultModalVisible] = useState(false);
  const [selectedTask, setSelectedTask] = useState<CollectionTask | null>(null);
  const [selectedTool, setSelectedTool] = useState<string>('subdomain-brute');

  const toolTypes = [
    { value: 'subdomain-brute', label: '子域名爆破', description: '通过字典爆破发现子域名' },
    { value: 'host-collision', label: 'Host碰撞', description: '通过Host头碰撞发现隐藏站点' },
    { value: 'url-check', label: 'URL测活', description: '批量检测URL可访问性' },
    { value: 'icp-query', label: 'ICP备案查询', description: '查询域名ICP备案信息' },
    { value: 'whois-query', label: 'WHOIS查询', description: '查询域名WHOIS信息' },
    { value: 'cert-transparency', label: '证书透明度', description: '通过证书透明度日志发现子域名' }
  ];

  const showExampleTasks = () => {
    const exampleTasks: CollectionTask[] = [
      {
        id: 0,
        name: '示例任务 - 子域名爆破',
        type: 'subdomain-brute',
        target: 'example.com',
        status: 'completed',
        progress: 100,
        result_count: 15,
        created_at: new Date().toISOString().split('T')[0],
        updated_at: new Date().toISOString().split('T')[0]
      }
    ];
    setTasks(exampleTasks);
    message.info('显示示例收集任务，点击"新建任务"开始创建真实任务');
  };

  const loadTasks = async () => {
    setLoading(true);
    try {
      const response = await apiService.infoGathering.getCollectionTasks();
      if (response.data && response.data.success) {
        const backendTasks = response.data.data || [];
        setTasks(backendTasks);
        if (backendTasks.length > 0) {
          console.log('从后端加载了真实收集任务数据');
        }
      } else {
        console.error('收集任务列表API返回错误:', response);
        showExampleTasks();
      }
    } catch (error) {
      console.error('加载收集任务失败:', error);
      showExampleTasks();
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadTasks();
    // 每5秒刷新一次任务状态
    const interval = setInterval(loadTasks, 5000);
    return () => clearInterval(interval);
  }, []);

  const handleExecuteTool = async (values: any) => {
    setExecuteLoading(true);
    try {
      const taskData = {
        type: selectedTool,
        target: values.target,
        name: values.name || `${getToolLabel(selectedTool)} - ${values.target}`,
        options: {
          threads: values.threads || 10,
          timeout: values.timeout || 30,
          dictionary: values.dictionary || '',
          custom_headers: values.custom_headers || '',
          additional_params: values.additional_params || ''
        }
      };

      let response;
      switch (selectedTool) {
        case 'subdomain-brute':
          response = await apiService.infoGathering.subdomainBrute(taskData);
          break;
        case 'host-collision':
          response = await apiService.infoGathering.hostCollision(taskData);
          break;
        case 'url-check':
          response = await apiService.infoGathering.urlCheck(taskData);
          break;
        case 'icp-query':
          response = await apiService.infoGathering.icpQuery(taskData);
          break;
        default:
          throw new Error('不支持的工具模块');
      }

      if (response.data && response.data.success) {
        message.success('收集任务已启动');
        loadTasks();
        setModalVisible(false);
        form.resetFields();
      } else {
        message.error(`任务启动失败: ${response.data?.message || '未知错误'}`);
      }
    } catch (error) {
      console.error('启动收集任务失败:', error);
      message.error('启动任务失败，请检查网络连接');
    } finally {
      setExecuteLoading(false);
    }
  };

  const handleStopTask = async (task: CollectionTask) => {
    try {
      const response = await apiService.infoGathering.stopCollectionTask(task.id.toString());
      if (response.data && response.data.success) {
        message.success('任务已停止');
        loadTasks();
      } else {
        message.error('停止任务失败');
      }
    } catch (error) {
      console.error('停止任务失败:', error);
      message.error('停止任务失败，请检查网络连接');
    }
  };

  const handleDeleteTask = async (task: CollectionTask) => {
    try {
      const response = await apiService.infoGathering.deleteCollectionTask(task.id.toString());
      if (response.data && response.data.success) {
        setTasks(tasks.filter(t => t.id !== task.id));
        message.success('任务删除成功');
      } else {
        message.error('删除任务失败');
      }
    } catch (error) {
      console.error('删除任务失败:', error);
      message.error('删除任务失败，请检查网络连接');
    }
  };

  const handleViewResults = async (task: CollectionTask) => {
    try {
      const response = await apiService.infoGathering.getCollectionResults(task.id.toString());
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

  const getToolLabel = (type: string) => {
    const tool = toolTypes.find(t => t.value === type);
    return tool?.label || type;
  };

  const getStatusTag = (status: string) => {
    const statusMap: Record<string, { color: string; text: string }> = {
      'pending': { color: 'processing', text: '等待中' },
      'running': { color: 'processing', text: '执行中' },
      'completed': { color: 'success', text: '已完成' },
      'failed': { color: 'error', text: '失败' },
      'stopped': { color: 'warning', text: '已停止' }
    };
    const statusInfo = statusMap[status] || { color: 'default', text: status };
    return <Tag color={statusInfo.color}>{statusInfo.text}</Tag>;
  };

  const renderToolSpecificFields = () => {
    switch (selectedTool) {
      case 'subdomain-brute':
        return (
          <>
            <Form.Item
              name="dictionary"
              label={<span style={{ color: '#00ff00' }}>字典文件</span>}
            >
              <Select placeholder="选择字典文件">
                <Option value="small.txt">小字典 (1000条)</Option>
                <Option value="medium.txt">中字典 (10000条)</Option>
                <Option value="large.txt">大字典 (50000条)</Option>
                <Option value="custom">自定义字典</Option>
              </Select>
            </Form.Item>
            <Form.Item
              name="threads"
              label={<span style={{ color: '#00ff00' }}>并发线程数</span>}
              initialValue={20}
            >
              <Input placeholder="1-100" style={{ width: '100%' }} />
            </Form.Item>
          </>
        );
      case 'host-collision':
        return (
          <>
            <Form.Item
              name="host_list"
              label={<span style={{ color: '#00ff00' }}>Host列表</span>}
              rules={[{ required: true, message: '请输入Host列表' }]}
            >
              <TextArea rows={4} placeholder="admin.example.com&#10;api.example.com&#10;test.example.com" />
            </Form.Item>
            <Form.Item
              name="custom_headers"
              label={<span style={{ color: '#00ff00' }}>自定义请求头</span>}
            >
              <TextArea rows={3} placeholder="User-Agent: Custom Agent&#10;Authorization: Bearer token" />
            </Form.Item>
          </>
        );
      case 'url-check':
        return (
          <>
            <Form.Item
              name="url_list"
              label={<span style={{ color: '#00ff00' }}>URL列表</span>}
              rules={[{ required: true, message: '请输入URL列表' }]}
            >
              <TextArea rows={4} placeholder="https://example.com&#10;https://api.example.com&#10;https://admin.example.com" />
            </Form.Item>
            <Form.Item
              name="check_ssl"
              label={<span style={{ color: '#00ff00' }}>检查SSL证书</span>}
              valuePropName="checked"
            >
              <input type="checkbox" />
            </Form.Item>
          </>
        );
      case 'icp-query':
        return (
          <Form.Item
            name="query_type"
            label={<span style={{ color: '#00ff00' }}>查询类型</span>}
            initialValue="domain"
          >
            <Select>
              <Option value="domain">域名查询</Option>
              <Option value="company">企业名称查询</Option>
              <Option value="license">备案号查询</Option>
            </Select>
          </Form.Item>
        );
      default:
        return null;
    }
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
      title: '工具模块',
      dataIndex: 'module',
      key: 'module',
      width: 120,
      render: (module: string) => <Tag color="blue">{getToolLabel(module)}</Tag>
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
      width: 120,
      render: (progress: number, record: CollectionTask) => (
        <Progress 
          percent={progress} 
          size="small" 
          status={record.status === 'failed' ? 'exception' : 'active'}
          strokeColor="#00ff00"
        />
      )
    },
    {
      title: '结果数量',
      dataIndex: 'result_count',
      key: 'result_count',
      width: 100,
      render: (count: number) => (
        <Tag color={count > 0 ? 'green' : 'default'}>{count}</Tag>
      )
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
      render: (_: any, record: CollectionTask) => (
        <Space>
          {record.status === 'running' ? (
            <Tooltip title="停止任务">
              <Button
                size="small"
                danger
                icon={<StopOutlined />}
                onClick={() => handleStopTask(record)}
              />
            </Tooltip>
          ) : null}
          {record.result_count > 0 && (
            <Tooltip title="查看结果">
              <Button
                size="small"
                icon={<EyeOutlined />}
                onClick={() => handleViewResults(record)}
              />
            </Tooltip>
          )}
          <Tooltip title="删除任务">
            <Popconfirm
              title="确认删除此任务？"
              onConfirm={() => handleDeleteTask(record)}
              okText="确认"
              cancelText="取消"
            >
              <Button
                size="small"
                danger
                icon={<DeleteOutlined />}
              />
            </Popconfirm>
          </Tooltip>
        </Space>
      ),
    },
  ];

  return (
    <div style={{ padding: '24px', background: '#000', minHeight: '100vh' }}>
      <div style={{ marginBottom: '24px' }}>
        <Row justify="space-between" align="middle">
          <Col>
            <h1 style={{ color: '#00ff00', margin: 0 }}>其他收集工具</h1>
          </Col>
          <Col>
            <Button
              type="primary"
              icon={<PlusOutlined />}
              onClick={() => {
                form.resetFields();
                setModalVisible(true);
              }}
              style={{ background: '#00ff00', borderColor: '#00ff00', color: '#000' }}
            >
              新建收集任务
            </Button>
          </Col>
        </Row>
      </div>

      <Card
        title={
          <Space>
            <span style={{ color: '#00ff00' }}>收集任务</span>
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
            showTotal: (total) => `共 ${total} 个收集任务`,
          }}
          style={{ 
            background: 'transparent',
            color: '#00ff00'
          }}
        />
      </Card>

      {/* 新建任务弹窗 */}
      <Modal
        title="新建收集任务"
        open={modalVisible}
        onCancel={() => {
          setModalVisible(false);
          form.resetFields();
        }}
        width={600}
        footer={null}
        styles={{ body: { background: '#1a1a1a', color: '#00ff00' } }}
      >
        <Form
          form={form}
          layout="vertical"
          onFinish={handleExecuteTool}
        >
          <Form.Item
            name="tool_type"
            label={<span style={{ color: '#00ff00' }}>工具模块</span>}
            rules={[{ required: true, message: '请选择工具模块' }]}
            initialValue={selectedTool}
          >
            <Select 
              placeholder="请选择工具模块"
              onChange={setSelectedTool}
            >
              {toolTypes.map(tool => (
                <Option key={tool.value} value={tool.value}>
                  <div>
                    <div>{tool.label}</div>
                    <div style={{ fontSize: '12px', color: '#666' }}>{tool.description}</div>
                  </div>
                </Option>
              ))}
            </Select>
          </Form.Item>

          <Form.Item
            name="name"
            label={<span style={{ color: '#00ff00' }}>任务名称</span>}
          >
            <Input placeholder="自定义任务名称（可选）" />
          </Form.Item>

          <Form.Item
            name="target"
            label={<span style={{ color: '#00ff00' }}>目标</span>}
            rules={[{ required: true, message: '请输入目标' }]}
          >
            <Input placeholder={
              selectedTool === 'icp-query' ? '域名或企业名称' :
              selectedTool === 'subdomain-brute' ? '主域名（如：example.com）' :
              selectedTool === 'host-collision' ? 'IP地址或域名' :
              selectedTool === 'url-check' ? '以换行分隔的URL列表' :
              '请输入目标'
            } />
          </Form.Item>

          {renderToolSpecificFields()}

          <Form.Item
            name="timeout"
            label={<span style={{ color: '#00ff00' }}>超时时间（秒）</span>}
            initialValue={30}
          >
            <Input placeholder="5-300" style={{ width: '100%' }} />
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
                loading={executeLoading}
                icon={<PlayCircleOutlined />}
                style={{ background: '#00ff00', borderColor: '#00ff00', color: '#000' }}
              >
                启动任务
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
        width={800}
        footer={null}
        styles={{ body: { background: '#1a1a1a', color: '#00ff00' } }}
      >
        {selectedTask && (
          <div>
            <div style={{ marginBottom: '16px' }}>
              <Space>
                <Tag color="blue">{getToolLabel(selectedTask.type)}</Tag>
                {getStatusTag(selectedTask.status)}
                <Tag color="green">结果: {selectedTask.result_count}</Tag>
              </Space>
            </div>
            <div style={{ 
              maxHeight: '400px', 
              overflow: 'auto', 
              background: '#000', 
              padding: '12px', 
              border: '1px solid #333',
              borderRadius: '4px'
            }}>
              {selectedTask.results && selectedTask.results.length > 0 ? (
                <pre style={{ 
                  color: '#00ff00', 
                  fontSize: '12px', 
                  lineHeight: '1.4',
                  margin: 0 
                }}>
                  {JSON.stringify(selectedTask.results, null, 2)}
                </pre>
              ) : (
                <div style={{ color: '#666', textAlign: 'center' }}>
                  暂无结果数据
                </div>
              )}
            </div>
          </div>
        )}
      </Modal>
    </div>
  );
}
