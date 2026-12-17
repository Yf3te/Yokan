'use client';

import React, { useState, useEffect } from 'react';
import {
  Table,
  Button,
  Input,
  Space,
  Tag,
  Modal,
  Form,
  App,
  Popconfirm
} from 'antd';
import type { TableRowSelection } from 'antd/es/table/interface';
import {
  PlusOutlined,
  EditOutlined,
  DeleteOutlined,
  SearchOutlined,
  PlayCircleOutlined
} from '@ant-design/icons';
import { useRouter } from 'next/navigation';
import apiService from '../api/apiService';
import { useDataCache, CACHE_KEYS } from '@/store/dataCache';
import { AppPageShell } from '@/components/layout/AppPageShell';

const { Search } = Input;

interface Project {
  id: number;
  name: string;
  description: string;
  status: 'pending' | 'running' | 'completed' | 'failed';
  target_count: number;
  progress: number;
  current_step?: string;
  latest_execution_id?: string;
  created_at: string;
}

export default function ProjectsPage() {
  const { message } = App.useApp();
  const [projects, setProjects] = useState<Project[]>([]);
  const [loading, setLoading] = useState(false);
  const [searchText, setSearchText] = useState('');
  const [modalVisible, setModalVisible] = useState(false);
  const [editingProject, setEditingProject] = useState<Project | null>(null);
  const [selectedRowKeys, setSelectedRowKeys] = useState<React.Key[]>([]);
  const [form] = Form.useForm();
  const router = useRouter();
  const cache = useDataCache();

  const showExampleData = () => {
    const exampleProjects: Project[] = [
      {
        id: 0, // 使用ID 0标识这是示例数据
        name: '示例项目 - 企业安全评估',
        description: '这是一个示例项目，展示如何创建和管理安全评估项目',
        status: 'pending',
        target_count: 0,
        progress: 0,
        created_at: new Date().toISOString().split('T')[0]
      }
    ];
    setProjects(exampleProjects);
    message.info('显示示例项目，点击"新建项目"开始创建真实项目');
  };

  const loadProjects = async () => {
    // 先尝试从缓存加载
    const cachedProjects = cache.get<Project[]>(CACHE_KEYS.PROJECTS);
    if (cachedProjects && cachedProjects.length > 0) {
      setProjects(cachedProjects);
      setLoading(false);
      // 后台静默刷新
      loadProjectsFromApi(true);
      return;
    }
    
    await loadProjectsFromApi(false);
  };
  
  const loadProjectsFromApi = async (silent: boolean = false) => {
    if (!silent) setLoading(true);
    try {
      const response = await apiService.projects.getAll();
      
      let backendProjects: Project[] = [];
      if (response) {
        if (response.success && Array.isArray(response.data?.items)) {
          backendProjects = response.data.items;
        } else if (response.success && Array.isArray(response.data)) {
          backendProjects = response.data;
        } else if (Array.isArray(response.data?.items)) {
          backendProjects = response.data.items;
        } else if (Array.isArray(response.data)) {
          backendProjects = response.data;
        } else if (Array.isArray(response.items)) {
          backendProjects = response.items;
        } else if (response.data?.data && Array.isArray(response.data.data)) {
          backendProjects = response.data.data;
        } else if (response.data?.data?.items && Array.isArray(response.data.data.items)) {
          backendProjects = response.data.data.items;
        } else {
          console.warn('⚠️ 未识别的项目列表响应格式:', response);
        }
      }
      
      setProjects(backendProjects);
      if (backendProjects.length > 0) {
        cache.set(CACHE_KEYS.PROJECTS, backendProjects, 5 * 60 * 1000);
      } else if (!silent) {
        showExampleData();
      }
    } catch (error) {
      if (!silent) {
        console.error('❌ 加载项目失败:', error);
        showExampleData();
      }
    } finally {
      if (!silent) setLoading(false);
    }
  };

  // 🔥 使用 ref 跟踪是否有运行中的项目，避免 useEffect 依赖 projects 导致无限循环
  const hasRunningProjectRef = React.useRef(false);
  
  // 更新 ref 值
  useEffect(() => {
    hasRunningProjectRef.current = projects.some(p => p.status === 'running');
  }, [projects]);

  useEffect(() => {
    loadProjects();
    
    // 🔥 自动轮询：如果有正在运行的项目，每3秒刷新一次
    const interval = setInterval(() => {
      if (hasRunningProjectRef.current) {
        loadProjectsFromApi(true); // 静默刷新
      }
    }, 3000);
    
    return () => clearInterval(interval);
  }, []); // 空依赖数组，只在组件挂载时执行一次

  const handleCreateProject = () => {
    setEditingProject(null);
    form.resetFields();
    setModalVisible(true);
  };

  const handleEditProject = (project: Project) => {
    setEditingProject(project);
    form.setFieldsValue(project);
    setModalVisible(true);
  };

  const handleDeleteProject = async (id: number) => {
    try {
      await apiService.projects.delete(id);
      setProjects(projects.filter(p => p.id !== id));
      message.success('项目删除成功');
    } catch (error) {
      console.error('删除项目失败:', error);
      // 仍然从界面删除，但显示警告
      setProjects(projects.filter(p => p.id !== id));
      message.warning('项目删除成功，但可能未同步到服务器');
    }
  };

  // 批量删除项目
  const handleBatchDelete = async () => {
    if (selectedRowKeys.length === 0) {
      message.warning('请先选择要删除的项目');
      return;
    }

    try {
      // 并发删除所有选中的项目
      await Promise.all(
        selectedRowKeys.map(id => apiService.projects.delete(Number(id)))
      );
      
      setProjects(projects.filter(p => !selectedRowKeys.includes(p.id)));
      setSelectedRowKeys([]);
      message.success(`成功删除 ${selectedRowKeys.length} 个项目`);
    } catch (error) {
      console.error('批量删除项目失败:', error);
      // 仍然从界面删除，但显示警告
      setProjects(projects.filter(p => !selectedRowKeys.includes(p.id)));
      setSelectedRowKeys([]);
      message.warning('项目删除成功，但可能未完全同步到服务器');
    }
  };

  const handleSaveProject = async (values: any) => {
    try {
      if (editingProject) {
        await apiService.projects.update(editingProject.id, values);
        setProjects(projects.map(p => 
          p.id === editingProject.id ? { ...p, ...values } : p
        ));
        message.success('项目更新成功');
      } else {
        console.log('📝 创建项目请求数据:', values);
        const response = await apiService.projects.create(values);
        console.log('📥 创建项目API完整响应:', response);
        
        // 处理不同的响应格式 - 更宽松的判断
        let success = false;
        let errorMsg = '';
        
        // 检查各种可能的成功响应格式
        if (response) {
          // 格式1: { data: { success: true } }
          if (response.data && response.data.success === true) {
            success = true;
          }
          // 格式2: { success: true }
          else if (response.success === true) {
            success = true;
          }
          // 格式3: { data: { id: xxx } } - 只要有返回的项目ID就算成功
          else if (response.data && response.data.id) {
            success = true;
          }
          // 格式4: 有status字段且不是错误
          else if (response.status && response.status >= 200 && response.status < 300) {
            success = true;
          }
          
          // 提取错误消息
          if (!success) {
            errorMsg = response?.data?.message || response?.message || '未知错误';
          }
        }
        
        if (success) {
          message.success('项目创建成功');
          setModalVisible(false);
          // 创建成功后重新加载项目列表
          await loadProjects();
        } else {
          console.error('❌ 创建项目API返回错误:', response);
          message.error(`创建项目失败: ${errorMsg}`);
          // 失败时不关闭弹窗，让用户可以修改重试
          return;
        }
      }
    } catch (error: any) {
      console.error('❌ 保存项目失败:', error);
      const errorMsg = error?.response?.data?.message || error?.message || '请检查网络连接';
      message.error(`保存失败: ${errorMsg}`);
      // 异常时也不关闭弹窗
    }
  };

  const handleProjectClick = (project: Project) => {
    router.push(`/projects/${project.id}/info-gathering`);
  };

  const filteredProjects = projects.filter(project =>
    project.name.toLowerCase().includes(searchText.toLowerCase())
  );

  const getProjectStepClassName = (status: Project['status']) => {
    if (status === 'running') return 'project-step running';
    if (status === 'completed') return 'project-step success';
    if (status === 'failed') return 'project-step danger';
    return 'project-step muted';
  };

  const getStatusColor = (status: string) => {
    const colors = {
      pending: 'default',
      running: 'processing',
      completed: 'success',
      failed: 'error'
    };
    return colors[status as keyof typeof colors] || 'default';
  };

  const getStatusText = (status: string) => {
    const texts = {
      pending: '未启动',
      running: '进行中',
      completed: '已完成',
      failed: '失败'
    };
    return texts[status as keyof typeof texts] || status;
  };

  const handleInputTargets = (projectId: number) => {
    router.push(`/projects/${projectId}/info-gathering`);
  };

  const handleViewProgress = async (project: Project) => {
    // 优先使用项目保存的 latest_execution_id
    let executionId = project.latest_execution_id;

    // 如果没有，尝试按项目ID获取最新执行记录
    if (!executionId) {
      try {
        const data = await apiService.executions.getByProject(project.id, { page: 1, size: 1, order: 'desc' });
        if (data?.data?.length > 0) {
          executionId = data.data[0].id?.toString();
        }
      } catch (error) {
        console.error('获取最新执行失败:', error);
      }
    }

    // 跳转
    if (executionId) {
      router.push(`/projects/${project.id}/progress?executionId=${executionId}`);
    } else {
      router.push(`/projects/${project.id}/progress`);
    }
  };

  const handleStopProject = async (projectId: number) => {
    try {
      await apiService.projects.pause(projectId.toString());
      message.success('项目已停止');
      loadProjects();
    } catch (error) {
      console.error('停止项目失败:', error);
      message.error('停止项目失败');
    }
  };

  const handleViewResults = (projectId: number) => {
    router.push(`/projects/${projectId}/settlement`);
  };

  // 行选择配置
  const rowSelection: TableRowSelection<Project> = {
    selectedRowKeys,
    onChange: (selectedKeys: React.Key[]) => {
      setSelectedRowKeys(selectedKeys);
    },
    getCheckboxProps: (record: Project) => ({
      disabled: record.id === 0, // 禁用示例项目的选择
    }),
  };

  const columns = [
    {
      title: '项目名称',
      dataIndex: 'name',
      key: 'name',
      width: 200,
      render: (text: string, record: Project) => (
        <Space>
          <div className={`project-status-dot ${record.status}`}></div>
          <span
            onClick={() => handleProjectClick(record)}
            className="hover-text-primary cyber-project-name project-name-link"
          >
            {text}
          </span>
        </Space>
      ),
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      width: 100,
      render: (status: string) => (
        <Tag color={getStatusColor(status)} className="project-status-tag">
          {getStatusText(status)}
        </Tag>
      ),
    },
    {
      title: '当前步骤',
      key: 'current_step',
      width: 250,
      render: (_: any, record: Project) => {
        if (record.status === 'pending') {
          return <span className={getProjectStepClassName('pending')}>等待配置</span>;
        } else if (record.status === 'running') {
          return (
            <span className={getProjectStepClassName('running')}>
              {record.current_step || '执行中...'}
            </span>
          );
        } else if (record.status === 'completed') {
          return <span className={getProjectStepClassName('completed')}>执行完成</span>;
        } else if (record.status === 'failed') {
          return <span className={getProjectStepClassName('failed')}>执行失败</span>;
        } else {
          return <span className={getProjectStepClassName('pending')}>-</span>;
        }
      },
    },
    {
      title: '创建时间',
      dataIndex: 'created_at',
      key: 'created_at',
      width: 150,
      render: (text: string) => <span className="project-created-at">{text}</span>
    },
    {
      title: '操作',
      key: 'action',
      width: 220,
      render: (_: any, record: Project) => (
        <Space size="small">
          {record.status === 'pending' && (
            <Button
              type="link"
              size="small"
              icon={<EditOutlined />}
              onClick={(e) => {
                e.stopPropagation();
                handleInputTargets(record.id);
              }}
            >
              配置
            </Button>
          )}
          {record.status === 'running' && (
            <>
              <Button
                type="link"
                size="small"
                onClick={(e) => {
                  e.stopPropagation();
                  handleViewProgress(record);
                }}
              >
                进度
              </Button>
              <Button
                type="text"
                danger
                size="small"
                onClick={(e) => {
                  e.stopPropagation();
                  handleStopProject(record.id);
                }}
              >
                停止
              </Button>
            </>
          )}
          {record.status === 'completed' && (
            <Button
              type="link"
              size="small"
              onClick={(e) => {
                e.stopPropagation();
                handleViewResults(record.id);
              }}
            >
              结果
            </Button>
          )}
          <Popconfirm
            title="确定删除此项目？"
            onConfirm={(e) => {
              e?.stopPropagation();
              handleDeleteProject(record.id);
            }}
            onCancel={(e) => e?.stopPropagation()}
          >
            <Button
              type="text"
              size="small"
              danger
              icon={<DeleteOutlined />}
              onClick={(e) => e.stopPropagation()}
            />
          </Popconfirm>
        </Space>
      ),
    },
  ];

  return (
    <AppPageShell
      title="项目列表"
      meta={
        <>
          <span>当前 {filteredProjects.length} / 总计 {projects.length}</span>
          <span>运行中 {projects.filter((item) => item.status === 'running').length}</span>
        </>
      }
    >
      <div className="app-page-fill">
        <div className="app-toolbar-row app-toolbar-row-tight app-toolbar-row-borderless app-toolbar-row-inline" style={{ flexWrap: 'nowrap', alignItems: 'center' }}>
          <div className="app-toolbar-cluster" style={{ flex: '0 0 auto', flexWrap: 'nowrap' }}>
            <span>当前 {filteredProjects.length}</span>
            <span>总计 {projects.length}</span>
            <span>运行中 {projects.filter((item) => item.status === 'running').length}</span>
          </div>
          <div className="app-toolbar-cluster app-toolbar-cluster-nowrap" style={{ flex: '0 0 auto', flexWrap: 'nowrap', marginLeft: 'auto' }}>
            <Search
              placeholder="搜索项目..."
              value={searchText}
              onChange={(e) => setSearchText(e.target.value)}
              className="project-search"
              size="small"
              allowClear
              style={{ width: 260, flex: '0 0 260px' }}
            />
            {selectedRowKeys.length > 0 && (
              <Popconfirm
                title={`确定删除选中的 ${selectedRowKeys.length} 个项目？`}
                onConfirm={handleBatchDelete}
                okText="确定"
                cancelText="取消"
              >
                <Button danger type="text" icon={<DeleteOutlined />} size="small">
                  批量删除 ({selectedRowKeys.length})
                </Button>
              </Popconfirm>
            )}
            <Button type="primary" icon={<PlusOutlined />} onClick={handleCreateProject} size="small" className="tool-page-primary-btn" style={{ flex: '0 0 auto' }}>
              新建项目
            </Button>
          </div>
        </div>
        <Table
          columns={columns}
          dataSource={filteredProjects}
          rowKey="id"
          loading={loading}
          size="middle"
          rowSelection={rowSelection}
          pagination={{
            total: filteredProjects.length,
            defaultPageSize: 20,
            size: 'small',
            showSizeChanger: true,
            pageSizeOptions: ['10', '20', '50', '100'],
            showQuickJumper: true,
            showTotal: (total) => <span className="project-table-total">共 {total} 个项目</span>,
          }}
          className="yokan-flex-table cyber-table"
        />
      </div>

      {/* 新建/编辑项目模态框 */}
      <Modal
        title={editingProject ? '编辑项目' : '新建项目'}
        open={modalVisible}
        onCancel={() => setModalVisible(false)}
        footer={null}
        width={500}
      >
        <Form
          form={form}
          layout="vertical"
          onFinish={handleSaveProject}
        >
          <Form.Item
            label="项目名称"
            name="name"
            rules={[{ required: true, message: '请输入项目名称' }]}
          >
            <Input placeholder="请输入项目名称" />
          </Form.Item>

          <Form.Item
            label="项目描述"
            name="description"
          >
            <Input.TextArea rows={3} placeholder="请输入项目描述" className="tool-page-textarea" />
          </Form.Item>

          <div className="project-modal-footer">
            <Space>
              <Button onClick={() => setModalVisible(false)}>
                取消
              </Button>
              <Button
                type="primary"
                htmlType="submit"
                className="tool-page-primary-btn"
              >
                {editingProject ? '更新' : '创建'}
              </Button>
            </Space>
          </div>
        </Form>
      </Modal>
    </AppPageShell>
  );
}
