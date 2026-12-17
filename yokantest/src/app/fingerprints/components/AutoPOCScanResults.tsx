'use client';

import React, { useState, useEffect, useRef } from 'react';
import { 
  App,
  Card, 
  Table, 
  Tag, 
  Button, 
  Space, 
  Progress, 
  Alert, 
  Descriptions, 
  Collapse,
  Badge,
  Tooltip,
  Modal
} from 'antd';
import { 
  BugOutlined, 
  ReloadOutlined, 
  EyeOutlined, 
  ClockCircleOutlined,
  CheckCircleOutlined,
  ExclamationCircleOutlined,
  StopOutlined
} from '@ant-design/icons';
import apiService from '../../api/apiService';
import { resolveResultTableScroll } from '@/components/resultTableScroll';
import POCResultRepeaterModal from '@/components/http/POCResultRepeaterModal';
import { frontendConsole } from '@/utils/frontendDebug';

const { Panel } = Collapse;
const console = frontendConsole;

interface AutoPOCScanResultsProps {
  fingerprintResults: any[];
  onRescan?: (url: string) => void;
}

interface POCScanTask {
  id: number;
  task_name: string;
  target: string;
  status: string;
  progress: number;
  vuln_count: number;
  total_results: number;
  error_message?: string;
  start_time: string;
  end_time?: string;
  fingerprint_result_id: number;
}

interface Vulnerability {
  id: string;
  name: string;
  severity: string;
  matched_at: string;
  type: string;
  tags?: string[];
  classification?: string;
  timestamp?: string;
  metadata?: {
    curl_command?: string;
    template_path?: string;
    matched_url?: string;
    [key: string]: any;
  };
}

const AutoPOCScanResults: React.FC<AutoPOCScanResultsProps> = ({ 
  fingerprintResults, 
  onRescan 
}) => {
  const { message } = App.useApp();
  const [tasks, setTasks] = useState<POCScanTask[]>([]);
  const [loading, setLoading] = useState(false);
  const [selectedTask, setSelectedTask] = useState<POCScanTask | null>(null);
  const [vulnerabilities, setVulnerabilities] = useState<Vulnerability[]>([]);
  const [detailModalVisible, setDetailModalVisible] = useState(false);
  const progressConnectionsRef = useRef<Map<number, EventSource>>(new Map());
  const initialMonitorTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const [selectedRowKeys, setSelectedRowKeys] = useState<React.Key[]>([]); // 🔥 批量选择
  const [vulnCache, setVulnCache] = useState<Map<number, Vulnerability[]>>(new Map()); // 🔥 漏洞数据缓存
  const [currentPage, setCurrentPage] = useState(1); // 🔥 当前页码
  const [pageSize, setPageSize] = useState(10); // 🔥 每页数量
  const [total, setTotal] = useState(0); // 🔥 总数
  const [autoRefresh, setAutoRefresh] = useState(true); // 🔥 自动刷新开关
  const [requestDetailVisible, setRequestDetailVisible] = useState(false); // 🔥 请求包详情弹窗
  const [selectedRequestVulnerability, setSelectedRequestVulnerability] = useState<Vulnerability | null>(null); // 🔥 选中的漏洞请求详情

  // 🔥 监听任务进度
  const startProgressMonitoring = (taskId: number) => {
    // 避免重复监听
    if (progressConnectionsRef.current.has(taskId)) {
      return;
    }

    try {
      const eventSource = apiService.poc.tasks.getProgress(taskId);

      const closeProgressConnection = () => {
        eventSource.close();
        progressConnectionsRef.current.delete(taskId);
      };

      const applyProgressPayload = (data: any) => {
        console.log(`📊 任务 ${taskId} 进度更新:`, data);

        // 更新任务列表中的进度
        setTasks(prevTasks => {
          // 🔥 确保prevTasks是数组
          if (!Array.isArray(prevTasks)) {
            console.warn('⚠️ prevTasks不是数组:', prevTasks);
            return [];
          }
          return prevTasks.map(task => 
            task.id === taskId 
              ? { ...task, progress: data.progress, status: data.status }
              : task
          );
        });

        // 如果任务完成，关闭连接
        if (data.status === 'completed' || data.status === 'failed' || data.status === 'cancelled') {
          closeProgressConnection();

          // 🔥 显示完成提示
          if (data.status === 'completed') {
            message.success(`任务 ${taskId} 扫描完成，正在刷新结果...`);
          } else if (data.status === 'failed') {
            message.warning(`任务 ${taskId} 扫描失败`);
          }

          // 刷新任务列表获取最终结果
          setTimeout(() => {
            fetchAutoScanTasks();
          }, 500); // 🔥 缩短延迟时间，更快刷新
        }
      };

      const handleProgressEvent = (event: Event) => {
        try {
          applyProgressPayload(JSON.parse((event as MessageEvent).data));
        } catch (error) {
          console.error('解析进度数据失败:', error);
        }
      };

      eventSource.addEventListener('progress', handleProgressEvent);
      eventSource.addEventListener('done', () => {
        closeProgressConnection();
        setTimeout(() => fetchAutoScanTasks(), 300);
      });
      eventSource.addEventListener('error', (event) => {
        console.error(`任务 ${taskId} 进度监听错误:`, event);
        closeProgressConnection();
      });
      // 兼容后端/代理把命名事件降级为 message 的情况
      eventSource.onmessage = handleProgressEvent;

      // 保存连接
      progressConnectionsRef.current.set(taskId, eventSource);
    } catch (error) {
      console.error(`启动任务 ${taskId} 进度监听失败:`, error);
    }
  };

  // 获取扫描任务列表
  const fetchAutoScanTasks = async (page = currentPage, size = pageSize) => {
    setLoading(true);
    try {
      // 🔥 使用正确的任务列表API，支持分页
      const response = await apiService.poc.tasks.list('', page, size);
      if (response.data.success) {
        // 获取所有POC扫描任务
        const responseData = response.data.data || {};
        console.log('📋 获取到任务列表响应:', responseData);
        
        // 🔥 从响应中正确提取任务数组和总数
        let allTasks = [];
        let totalCount = 0;
        
        if (Array.isArray(responseData)) {
          // 如果直接是数组
          allTasks = responseData;
          totalCount = responseData.length;
        } else if (responseData.tasks && Array.isArray(responseData.tasks)) {
          // 如果是 {tasks: [], total: N} 结构
          allTasks = responseData.tasks;
          totalCount = responseData.total || allTasks.length;
        } else if (responseData.data && Array.isArray(responseData.data)) {
          // 如果是 {data: []} 结构
          allTasks = responseData.data;
          totalCount = allTasks.length;
        }
        
        console.log('📋 提取到的任务数组:', allTasks.length, '个任务, 总数:', totalCount);
        console.log('📋 任务列表类型:', typeof allTasks, '是否为数组:', Array.isArray(allTasks));
        
        setTasks(allTasks);
        setTotal(totalCount); // 🔥 设置总数

        // 🔥 为运行中的任务启动进度监听
        allTasks.forEach((task: POCScanTask) => {
          if (task.status === 'running' && !progressConnectionsRef.current.has(task.id)) {
            startProgressMonitoring(task.id);
          }
        });

        // 🔥 后台预加载已完成任务的漏洞数据（最多预加载前5个，去重）
        const completedTasks = allTasks.filter((task: POCScanTask) => 
          task.status === 'completed' && task.vuln_count > 0
        ).slice(0, 5);
        
        // 🔥 使用Set去重任务ID
        const taskIdsToLoad = new Set<number>();
        completedTasks.forEach((task: POCScanTask) => {
          if (!vulnCache.has(task.id)) {
            taskIdsToLoad.add(task.id);
          }
        });
        
        // 批量加载
        taskIdsToLoad.forEach((taskId) => {
          apiService.poc.tasks.getResult(taskId).then(response => {
              if (response.data.success && response.data.data) {
                const resultData = response.data.data;
                let vulnData: Vulnerability[] = [];
                
                if (resultData.result) {
                  if (Array.isArray(resultData.result)) {
                    vulnData = resultData.result;
                  } else if (resultData.result.data && Array.isArray(resultData.result.data)) {
                    vulnData = resultData.result.data;
                  } else if (resultData.result.vulnerabilities && Array.isArray(resultData.result.vulnerabilities)) {
                    vulnData = resultData.result.vulnerabilities;
                  }
                }
                
                if (vulnData.length > 0) {
                  setVulnCache(prev => {
                    const newCache = new Map(prev);
                    newCache.set(taskId, vulnData);
                    console.log(`🔄 预加载任务 ${taskId} 的漏洞数据:`, vulnData.length, '条');
                    return newCache;
                  });
                }
              }
            }).catch(error => {
              console.error(`预加载任务 ${taskId} 失败:`, error);
            });
        });
        
        console.log(`📊 预加载任务数量: ${taskIdsToLoad.size} 个`);
      }
    } catch (error) {
      console.error('获取扫描任务失败:', error);
      message.error('获取扫描任务失败');
    } finally {
      setLoading(false);
    }
  };

  // 查看任务详情
  const viewTaskDetail = async (task: POCScanTask) => {
    setSelectedTask(task);
    setDetailModalVisible(true);
    
    // 🔥 先检查缓存
    if (vulnCache.has(task.id)) {
      console.log('✅ 从缓存中获取漏洞数据');
      setVulnerabilities(vulnCache.get(task.id) || []);
      return;
    }
    
    try {
      const response = await apiService.poc.tasks.getResult(task.id);
      console.log('🔍 获取任务详情响应:', response.data);
      
      if (response.data.success && response.data.data) {
        const resultData = response.data.data;
        console.log('📋 任务结果数据:', resultData);
        console.log('📋 resultData.result:', resultData.result);
        
        // 🔥 修复：从result字段获取漏洞数据
        let vulnData = [];
        
        // 方式1：从data.result (后端返回格式)
        if (resultData.result) {
          console.log('📦 result字段类型:', typeof resultData.result);
          console.log('📦 result字段内容:', resultData.result);
          
          // result可能是对象或数组
          if (Array.isArray(resultData.result)) {
            vulnData = resultData.result;
            console.log('✅ result是数组，直接使用');
          } else if (resultData.result.data && Array.isArray(resultData.result.data)) {
            vulnData = resultData.result.data;
            console.log('✅ 从result.data获取到数据');
          } else if (resultData.result.vulnerabilities && Array.isArray(resultData.result.vulnerabilities)) {
            vulnData = resultData.result.vulnerabilities;
            console.log('✅ 从result.vulnerabilities获取到数据');
          } else {
            console.warn('⚠️ result字段格式不是预期的数组:', resultData.result);
          }
        }
        // 方式2：从data.vulnerabilities (备用)
        else if (resultData.vulnerabilities && Array.isArray(resultData.vulnerabilities)) {
          vulnData = resultData.vulnerabilities;
          console.log('✅ 从data.vulnerabilities获取到数据');
        }
        // 方式3：从data.data (备用)
        else if (resultData.data && Array.isArray(resultData.data)) {
          vulnData = resultData.data;
          console.log('✅ 从data.data获取到数据');
        }
        
        console.log('💾 最终设置漏洞数据，共', vulnData.length, '条');
        console.log('💾 漏洞数据详情:', vulnData);
        setVulnerabilities(vulnData);
        
        // 🔥 更新缓存
        setVulnCache(prev => {
          const newCache = new Map(prev);
          newCache.set(task.id, vulnData);
          return newCache;
        });
      } else {
        console.warn('⚠️ 响应数据格式异常:', response.data);
        setVulnerabilities([]);
      }
    } catch (error) {
      console.error('获取任务详情失败:', error);
      message.error('获取任务详情失败');
    }
  };

  // 🔥 批量删除任务
  const handleBatchDelete = async () => {
    if (selectedRowKeys.length === 0) {
      message.warning('请先选择要删除的任务');
      return;
    }

    try {
      message.loading('正在删除任务...', 0);
      
      // 调用删除API（假设后端有批量删除接口）
      for (const taskId of selectedRowKeys) {
        try {
          await apiService.poc.tasks.delete(Number(taskId));
        } catch (error) {
          console.error(`删除任务 ${taskId} 失败:`, error);
        }
      }
      
      message.destroy();
      message.success(`成功删除 ${selectedRowKeys.length} 个任务`);
      setSelectedRowKeys([]);
      
      // 重新加载任务列表
      fetchAutoScanTasks();
    } catch (error) {
      message.destroy();
      console.error('批量删除失败:', error);
      message.error('批量删除失败');
    }
  };

  // 重新扫描
  const handleRescan = async (task: POCScanTask) => {
    try {
      // 🔥 确保fingerprintResults是数组
      if (!Array.isArray(fingerprintResults)) {
        console.error('❌ fingerprintResults不是数组:', fingerprintResults);
        message.error('指纹结果数据格式错误');
        return;
      }
      
      // 找到对应的指纹结果
      const fingerprintResult = fingerprintResults.find(
        result => result.id === task.fingerprint_result_id
      );
      
      if (!fingerprintResult) {
        message.error('未找到对应的指纹结果');
        return;
      }

      message.loading('正在提交重新扫描任务...', 0);
      
      // 提交新的扫描任务
      const response = await apiService.poc.tasks.submit({
        target: task.target,
        fingerprint_result_id: task.fingerprint_result_id,
        task_name: `重新扫描 - ${task.target}`,
        scan_type: 'auto'
      });

      if (response.data.success) {
        message.destroy();
        message.success('重新扫描任务已提交');
        // 刷新任务列表
        fetchAutoScanTasks();
        
        // 如果有回调函数，调用它
        if (onRescan) {
          onRescan(task.target);
        }
      } else {
        message.destroy();
        message.error(response.data.message || '提交重新扫描任务失败');
      }
    } catch (error) {
      message.destroy();
      console.error('重新扫描失败:', error);
      message.error('重新扫描失败');
    }
  };

  // 获取状态标签
  const getStatusTag = (status: string, progress: number) => {
    switch (status) {
      case 'running':
        return (
          <div style={{ minWidth: '140px' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '4px' }}>
              <Tag icon={<ClockCircleOutlined />} color="processing">扫描中</Tag>
              <span style={{ fontSize: '12px', fontWeight: 'bold', color: '#1890ff' }}>
                {progress || 0}%
              </span>
            </div>
            <Progress 
              percent={progress || 0} 
              size="small" 
              showInfo={false}
              strokeColor="#1890ff"
              style={{ margin: 0 }}
            />
          </div>
        );
      case 'completed':
        return <Tag icon={<CheckCircleOutlined />} color="success">已完成</Tag>;
      case 'failed':
        return <Tag icon={<ExclamationCircleOutlined />} color="error">失败</Tag>;
      case 'cancelled':
        return <Tag icon={<StopOutlined />} color="default">已取消</Tag>;
      default:
        return <Tag color="default">{status}</Tag>;
    }
  };

  // 获取严重性标签颜色
  const getSeverityColor = (severity: string) => {
    switch (severity.toLowerCase()) {
      case 'critical': return 'red';
      case 'high': return 'orange';
      case 'medium': return 'gold';
      case 'low': return 'blue';
      case 'info': return 'green';
      default: return 'default';
    }
  };

  // 表格列定义
  const columns = [
    {
      title: '目标',
      dataIndex: 'target',
      key: 'target',
      width: 180, // 🔥 极致紧凑的目标列宽度
      render: (target: string) => (
        <Tooltip title={target}>
          <span style={{ 
            display: 'inline-block', 
            maxWidth: '170px', 
            overflow: 'hidden', 
            textOverflow: 'ellipsis',
            whiteSpace: 'nowrap',
            fontSize: '11px'
          }}>
            {target}
          </span>
        </Tooltip>
      ),
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      width: 110, // 🔥 极致紧凑的状态列宽度
      render: (status: string, record: POCScanTask) => getStatusTag(status, record.progress),
    },
    {
      title: '漏洞',
      dataIndex: 'vuln_count',
      key: 'vuln_count',
      width: 55, // 🔥 极致紧凑的漏洞数量列宽度
      render: (count: number) => (
        <Badge 
          count={count} 
          style={{ backgroundColor: count > 0 ? '#f50' : '#52c41a' }}
          showZero
        />
      ),
    },
    {
      title: '扫描时间',
      dataIndex: 'start_time',
      key: 'start_time',
      width: 125, // 🔥 极致紧凑的扫描时间列宽度
      render: (time: string) => (
        <span style={{ fontSize: '11px' }}>
          {new Date(time).toLocaleString('zh-CN', { 
            year: 'numeric',
            month: '2-digit',
            day: '2-digit',
            hour: '2-digit',
            minute: '2-digit',
            second: '2-digit',
            hour12: false
          }).replace(/\//g, '-')}
        </span>
      ),
    },
    {
      title: '操作',
      key: 'actions',
      width: 90, // 🔥 极致紧凑的操作列宽度
      render: (_: any, record: POCScanTask) => (
        <Space>
          <Button
            type="primary"
            size="small"
            icon={<EyeOutlined />}
            onClick={() => viewTaskDetail(record)}
          >
            查看详情
          </Button>
          <Button
            type="default"
            size="small"
            icon={<ReloadOutlined />}
            onClick={() => handleRescan(record)}
            disabled={record.status === 'running'}
          >
            重新扫描
          </Button>
        </Space>
      ),
    },
  ];

  // 🔥 查看请求包详情
  const handleViewRequest = (vuln: Vulnerability) => {
    setSelectedRequestVulnerability(vuln);
    setRequestDetailVisible(true);
  };

  // 漏洞详情表格列
  const vulnColumns = [
    {
      title: 'POC ID',
      dataIndex: 'id',
      key: 'id',
      width: 160,
      ellipsis: true,
      render: (id: string) => (
        <Tooltip title={id}>
          <span style={{ fontSize: '11px' }}>{id}</span>
        </Tooltip>
      ),
    },
    {
      title: '漏洞名称',
      dataIndex: 'name',
      key: 'name',
      width: 280,
      ellipsis: true,
      render: (name: string) => (
        <Tooltip title={name}>
          <span style={{ fontSize: '11px' }}>{name}</span>
        </Tooltip>
      ),
    },
    {
      title: '严重性',
      dataIndex: 'severity',
      key: 'severity',
      width: 80,
      render: (severity: string) => (
        <Tag color={getSeverityColor(severity)} style={{ fontSize: '10px' }}>
          {severity.toUpperCase()}
        </Tag>
      ),
    },
    {
      title: '匹配位置',
      dataIndex: 'matched_at',
      key: 'matched_at',
      width: 200,
      ellipsis: true,
      render: (url: string) => (
        <Tooltip title={url}>
          <a href={url} target="_blank" rel="noopener noreferrer" style={{ fontSize: '11px' }}>
            {url && url.length > 30 ? `${url.substring(0, 30)}...` : (url || '-')}
          </a>
        </Tooltip>
      ),
    },
    {
      title: '操作',
      key: 'actions',
      width: 100,
      fixed: 'right' as const,
      render: (_: any, record: Vulnerability) => (
        <Button
          type="link"
          size="small"
          disabled={
            !record.metadata?.curl_command &&
            !record.metadata?.http_request &&
            !record.matched_at &&
            !record.metadata?.matched_url
          }
          onClick={() => handleViewRequest(record)}
          style={{ fontSize: '11px', padding: '0 4px' }}
        >
          查看请求包
        </Button>
      ),
    },
  ];

  useEffect(() => {
    fetchAutoScanTasks();
    
    // 🔥 检查URL参数中是否有指定的任务ID
    const urlParams = new URLSearchParams(window.location.search);
    const taskIdParam = urlParams.get('taskId');
    if (taskIdParam) {
      const taskId = parseInt(taskIdParam, 10);
      if (!isNaN(taskId)) {
        console.log(`🎯 URL参数指定任务ID: ${taskId}，开始监听进度`);
        // 延迟一下，确保任务列表已加载
        initialMonitorTimerRef.current = setTimeout(() => {
          startProgressMonitoring(taskId);
        }, 1000);
      }
    }
    
    // 🔥 组件卸载时清理所有连接
    return () => {
      if (initialMonitorTimerRef.current) {
        clearTimeout(initialMonitorTimerRef.current);
        initialMonitorTimerRef.current = null;
      }
      progressConnectionsRef.current.forEach((eventSource) => {
        eventSource.close();
      });
      progressConnectionsRef.current.clear();
    };
  }, []); // 🔥 修复：移除fingerprintResults依赖，避免无限重新渲染

  // 🔥 智能轮询：只在有运行中任务且自动刷新开启时才轮询
  useEffect(() => {
    // 检查是否有运行中的任务
    const hasRunningTasks = tasks.some(task => task.status === 'running');
    
    if (!hasRunningTasks || !autoRefresh) {
      return; // 没有运行中任务或自动刷新关闭，不启动轮询
    }

    console.log('📡 启动智能轮询（因为有运行中任务）');
    const interval = setInterval(() => {
      fetchAutoScanTasks();
    }, 60000); // 降低频率到60秒（SSE已提供实时更新，这里只是保底）

    return () => {
      console.log('🔴 停止智能轮询');
      clearInterval(interval);
    };
  }, [tasks, autoRefresh]); // 🔥 依赖tasks和autoRefresh，动态调整

  return (
    <>
      <style jsx global>{`
        .ultra-compact-table .ant-table-thead > tr > th,
        .ultra-compact-table .ant-table-tbody > tr > td {
          padding: 4px 4px !important;
        }
        .ultra-compact-table .ant-table-thead > tr > th {
          font-size: 11px;
          font-weight: 600;
        }
        .ultra-compact-table .ant-table-tbody > tr > td {
          font-size: 11px;
        }
        .ultra-compact-table .ant-table-selection-column {
          width: 32px !important;
          padding: 4px 2px !important;
        }
      `}</style>
      <Card
      title={
        <Space>
          <BugOutlined />
          自动POC扫描结果
          <Badge count={tasks.length} style={{ backgroundColor: '#52c41a' }} />
        </Space>
      }
      extra={
        <Space>
          <Button
            danger
            icon={<StopOutlined />}
            onClick={handleBatchDelete}
            disabled={selectedRowKeys.length === 0}
          >
            批量删除{selectedRowKeys.length > 0 ? ` (${selectedRowKeys.length})` : ''}
          </Button>
          <Tooltip title={autoRefresh ? "点击暂停自动刷新，方便查看详情" : "点击恢复自动刷新"}>
            <Button
              type={autoRefresh ? "default" : "primary"}
              icon={autoRefresh ? <StopOutlined /> : <ReloadOutlined />}
              onClick={() => setAutoRefresh(!autoRefresh)}
            >
              {autoRefresh ? '暂停刷新' : '恢复刷新'}
            </Button>
          </Tooltip>
          <Button
            icon={<ReloadOutlined />}
            onClick={() => fetchAutoScanTasks()}
            loading={loading}
          >
            立即刷新
          </Button>
        </Space>
      }
      style={{ height: '100%', display: 'flex', flexDirection: 'column', overflow: 'hidden' }}
      styles={{ body: { flex: 1, display: 'flex', flexDirection: 'column', overflow: 'hidden' } }}
    >
      {tasks.length === 0 && !loading ? (
        <Alert
          message="暂无自动扫描任务"
          description="当指纹识别完成后，系统会自动触发POC扫描任务"
          type="info"
          showIcon
        />
      ) : (
        <div style={{ flex: 1, overflow: 'hidden', display: 'flex', flexDirection: 'column' }}>
          <Table
            columns={columns}
            dataSource={tasks}
            rowKey="id"
            loading={loading}
            size="small"
            rowSelection={{
              selectedRowKeys,
              onChange: (keys) => setSelectedRowKeys(keys),
            }}
            tableLayout="fixed"
            pagination={{
              current: currentPage,
              pageSize: pageSize,
              total: total,
              showSizeChanger: true,
              showQuickJumper: true,
              showTotal: (total) => `共 ${total} 个任务`,
              pageSizeOptions: ['10', '20', '50', '100'],
              onChange: (page, size) => {
                setCurrentPage(page);
                setPageSize(size || 10);
                fetchAutoScanTasks(page, size || 10);
              },
            }}
            className="yokan-flex-table ultra-compact-table"
          />
        </div>
      )}

      {/* 任务详情模态框 */}
      <Modal
        title={`扫描详情 - ${selectedTask?.target}`}
        open={detailModalVisible}
        onCancel={() => setDetailModalVisible(false)}
        width={1000}
        centered
        footer={[
          <Button key="close" onClick={() => setDetailModalVisible(false)}>
            关闭
          </Button>,
          selectedTask && (
            <Button 
              key="rescan" 
              type="primary" 
              icon={<ReloadOutlined />}
              onClick={() => {
                handleRescan(selectedTask);
                setDetailModalVisible(false);
              }}
              disabled={selectedTask.status === 'running'}
            >
              重新扫描
            </Button>
          ),
        ]}
      >
        {selectedTask && (
          <div>
            <Descriptions bordered size="small" column={2}>
              <Descriptions.Item label="任务ID">{selectedTask.id}</Descriptions.Item>
              <Descriptions.Item label="状态">
                {getStatusTag(selectedTask.status, selectedTask.progress)}
              </Descriptions.Item>
              <Descriptions.Item label="目标URL" span={2}>
                <a href={selectedTask.target} target="_blank" rel="noopener noreferrer">
                  {selectedTask.target}
                </a>
              </Descriptions.Item>
              <Descriptions.Item label="开始时间">
                {new Date(selectedTask.start_time).toLocaleString()}
              </Descriptions.Item>
              <Descriptions.Item label="结束时间">
                {selectedTask.end_time ? new Date(selectedTask.end_time).toLocaleString() : '-'}
              </Descriptions.Item>
              <Descriptions.Item label="漏洞数量">
                <Badge count={selectedTask.vuln_count} style={{ backgroundColor: '#f50' }} />
              </Descriptions.Item>
              <Descriptions.Item label="扫描进度">
                <Progress percent={selectedTask.progress} size="small" />
              </Descriptions.Item>
              {selectedTask.error_message && (
                <Descriptions.Item label="错误信息" span={2}>
                  <Alert message={selectedTask.error_message} type="error" />
                </Descriptions.Item>
              )}
            </Descriptions>

            {vulnerabilities.length > 0 && (
              <div style={{ marginTop: 16 }}>
                <h4>发现的漏洞:</h4>
                <Table
                  columns={vulnColumns}
                  dataSource={vulnerabilities}
                  rowKey="id"
                  pagination={vulnerabilities.length > 10 ? { defaultPageSize: 10, showSizeChanger: true } : false}
                  size="small"
                  tableLayout="fixed"
                  scroll={resolveResultTableScroll(vulnColumns, { y: 300 })}
                  style={{ maxWidth: '100%' }}
                />
              </div>
            )}
          </div>
        )}
      </Modal>

      <POCResultRepeaterModal
        open={requestDetailVisible}
        result={
          selectedRequestVulnerability
            ? {
                ...selectedRequestVulnerability,
                target:
                  selectedRequestVulnerability.matched_at ||
                  selectedRequestVulnerability.metadata?.matched_url,
                vulnerability: selectedRequestVulnerability.name,
              }
            : null
        }
        onClose={() => {
          setRequestDetailVisible(false);
          setSelectedRequestVulnerability(null);
        }}
      />
    </Card>
    </>
  );
};

export default AutoPOCScanResults;
