'use client';

import React, { useCallback, useEffect, useRef } from 'react';
import { App, Modal, Progress, Alert, Space, Tag, Button, Collapse, List, Descriptions, Statistic, Row, Col } from 'antd';
import { 
  ClockCircleOutlined, 
  CheckCircleOutlined, 
  CloseCircleOutlined, 
  SyncOutlined,
  StopOutlined,
  BugOutlined,
  WarningOutlined 
} from '@ant-design/icons';
import apiService from '../../api/apiService';
import { usePersistentStateEx } from '@/hooks/usePersistentState';

const { Panel } = Collapse;

interface POCAsyncScanModalProps {
  visible: boolean;
  taskId: number | null;
  onClose: () => void;
}

interface TaskProgress {
  task_id: number;
  status: string;
  progress: number;
  vuln_count: number;
  total_results: number;
  error_message?: string;
  start_time?: string;
  end_time?: string;
}

interface TaskResult {
  task: any;
  parsed_results: any;
}

interface PersistedPOCAsyncScanState {
  progress: TaskProgress | null;
  result: TaskResult | null;
  loading: boolean;
}

const EMPTY_POC_ASYNC_SCAN_STATE: PersistedPOCAsyncScanState = {
  progress: null,
  result: null,
  loading: false,
};

const POCAsyncScanModal: React.FC<POCAsyncScanModalProps> = ({ visible, taskId, onClose }) => {
  const { message } = App.useApp();
  const currentTaskKey = taskId != null ? String(taskId) : 'none';
  const [scanSnapshots, setScanSnapshots] = usePersistentStateEx<Record<string, PersistedPOCAsyncScanState>>(
    'poc-async-scan:tasks',
    {},
    { driver: 'indexeddb', debounceMs: 200, compress: true },
  );
  const currentSnapshot = scanSnapshots[currentTaskKey] || EMPTY_POC_ASYNC_SCAN_STATE;
  const progress = currentSnapshot.progress;
  const result = currentSnapshot.result;
  const loading = currentSnapshot.loading;
  const updateCurrentSnapshot = useCallback((patch: Partial<PersistedPOCAsyncScanState>) => {
    setScanSnapshots(prev => ({
      ...prev,
      [currentTaskKey]: {
        ...EMPTY_POC_ASYNC_SCAN_STATE,
        ...(prev[currentTaskKey] || {}),
        ...patch,
      },
    }));
  }, [currentTaskKey, setScanSnapshots]);
  const setProgress = useCallback((nextProgress: TaskProgress | null) => {
    updateCurrentSnapshot({ progress: nextProgress });
  }, [updateCurrentSnapshot]);
  const setResult = useCallback((nextResult: TaskResult | null) => {
    updateCurrentSnapshot({ result: nextResult });
  }, [updateCurrentSnapshot]);
  const setLoading = useCallback((nextLoading: boolean) => {
    updateCurrentSnapshot({ loading: nextLoading });
  }, [updateCurrentSnapshot]);
  const eventSourceRef = useRef<EventSource | null>(null);
  const activeTaskIdRef = useRef<number | null>(null);

  // 监听任务进度（使用SSE）
  useEffect(() => {
    if (!visible || !taskId) {
      return;
    }

    console.log(`🔗 开始监听任务进度: ${taskId}`);
    activeTaskIdRef.current = taskId;
    setLoading(true);
    if (progress?.task_id !== taskId) {
      setProgress(null);
    }
    const resultTaskId = result?.task?.id ?? result?.task?.task_id;
    if (resultTaskId !== taskId) {
      setResult(null);
    }

    // 页面跳走期间任务可能已经完成；先尝试拉一次结果，避免只依赖 SSE done 事件。
    apiService.poc.tasks.getResult(taskId)
      .then((response) => {
        if (activeTaskIdRef.current !== taskId) {
          return;
        }
        if (response.data?.success && response.data?.data) {
          const task = response.data.data.task;
          if (task?.status === 'completed' || task?.status === 'failed' || task?.status === 'cancelled') {
            setResult(response.data.data);
            setProgress({
              task_id: taskId,
              status: task.status,
              progress: task.progress || (task.status === 'completed' ? 100 : 0),
              vuln_count: task.vuln_count || 0,
              total_results: task.total_results || 0,
              error_message: task.error_message,
              start_time: task.start_time,
              end_time: task.end_time,
            });
            setLoading(false);
          }
        }
      })
      .catch(() => {
        // 任务尚未完成时 result 接口可能返回 404/空数据，继续走 SSE。
      });

    // 创建SSE连接：通过 apiService 追加 token 查询参数，避免受保护 SSE 接口 401 后按钮/弹窗闪退
    const eventSource = apiService.poc.tasks.getProgress(taskId);
    eventSourceRef.current = eventSource;

    eventSource.addEventListener('progress', (event) => {
      try {
        if (activeTaskIdRef.current !== taskId) {
          return;
        }
        const data = JSON.parse(event.data);
        console.log('📊 收到进度更新:', data);
        setProgress(data);
      } catch (error) {
        console.error('解析进度数据失败:', error);
      }
    });

    eventSource.addEventListener('done', async (event) => {
      console.log('✅ 任务完成，加载结果...');
      eventSource.close();
      eventSourceRef.current = null;

      // 获取任务结果
      try {
        const response = await apiService.poc.tasks.getResult(taskId);
        if (activeTaskIdRef.current !== taskId) {
          return;
        }
        if (response.data.success) {
          setResult(response.data.data);
          console.log('📦 任务结果:', response.data.data);
          
          // 🔥 同步更新进度状态为completed、100%
          setProgress({
            task_id: taskId,
            status: response.data.data.task.status,
            progress: response.data.data.task.progress || 100,
            vuln_count: response.data.data.task.vuln_count || 0,
            total_results: response.data.data.task.total_results || 0,
            error_message: response.data.data.task.error_message,
            start_time: response.data.data.task.start_time,
            end_time: response.data.data.task.end_time,
          });
        }
      } catch (error) {
        console.error('获取任务结果失败:', error);
      }
      
      setLoading(false);
    });

    eventSource.addEventListener('error', (event) => {
      if (activeTaskIdRef.current !== taskId) {
        return;
      }
      console.error('❌ SSE连接错误:', event);
      eventSource.close();
      eventSourceRef.current = null;
      setLoading(false);
    });

    eventSource.onerror = () => {
      if (activeTaskIdRef.current !== taskId) {
        return;
      }
      console.error('❌ SSE连接中断');
      eventSource.close();
      eventSourceRef.current = null;
      setLoading(false);
    };

    // 清理函数
    return () => {
      if (eventSourceRef.current) {
        console.log('🔌 关闭SSE连接');
        eventSourceRef.current.close();
        eventSourceRef.current = null;
      }
      if (activeTaskIdRef.current === taskId) {
        activeTaskIdRef.current = null;
      }
    };
  }, [visible, taskId]);

  // 取消任务
  const handleCancelTask = async () => {
    if (!taskId) return;

    try {
      await apiService.poc.tasks.cancel(taskId);
      if (eventSourceRef.current) {
        eventSourceRef.current.close();
        eventSourceRef.current = null;
      }
      onClose();
    } catch (error) {
      console.error('取消任务失败:', error);
    }
  };

  // 获取状态颜色
  const getStatusColor = (status: string) => {
    switch (status) {
      case 'completed':
        return 'success';
      case 'failed':
      case 'cancelled':
        return 'error';
      case 'running':
        return 'processing';
      default:
        return 'default';
    }
  };

  // 获取状态文本
  const getStatusText = (status: string) => {
    switch (status) {
      case 'pending':
        return '等待中';
      case 'running':
        return '执行中';
      case 'completed':
        return '已完成';
      case 'failed':
        return '失败';
      case 'cancelled':
        return '已取消';
      default:
        return status;
    }
  };

  // 渲染漏洞列表
  const renderVulnerabilities = () => {
    if (!result || !result.parsed_results || !result.parsed_results.data) {
      return null;
    }

    const rawData = result.parsed_results.data.data || [];
    const vulnerabilities = rawData.filter((item: any) => {
      if (item['template-id'] || item.templateID) return true;
      if (item.info && typeof item.info === 'object') return true;
      if (item.matched || item['matched-at']) return true;
      if (item.type && item.message && !item.host) return false;
      return true;
    });

    if (vulnerabilities.length === 0) {
      return <Alert message="未发现漏洞" type="success" showIcon />;
    }

    return (
      <List
        split={false}
        dataSource={vulnerabilities}
        renderItem={(vuln: any, index: number) => {
          const info = vuln.info || {};
          const templateId = vuln['template-id'] || vuln.templateID || info.name || 'Unknown';
          const severity = (info.severity || 'info').toLowerCase();
          const severityColor = 
            severity === 'critical' ? '#8b0000' :
            severity === 'high' ? '#ff4d4f' :
            severity === 'medium' ? '#fa8c16' :
            severity === 'low' ? '#1890ff' : '#52c41a';
          
          return (
            <List.Item style={{ 
              background: index % 2 === 0 ? 'rgba(0, 255, 136, 0.03)' : 'rgba(24, 144, 255, 0.03)',
              padding: '10px 12px',
              borderLeft: `4px solid ${severityColor}`,
              border: '1px solid rgba(0, 255, 136, 0.15)',
              marginBottom: '8px'
            }}>
              <div style={{ width: '100%' }}>
                <div style={{ 
                  display: 'flex', 
                  justifyContent: 'space-between', 
                  alignItems: 'center',
                  marginBottom: '6px'
                }}>
                  <Space size={8}>
                    <Tag color={severityColor} style={{ 
                      fontSize: '11px', 
                      fontWeight: 'bold',
                      padding: '2px 8px',
                      margin: 0
                    }}>
                      {severity.toUpperCase()}
                    </Tag>
                    <span style={{ 
                      fontSize: '14px', 
                      fontWeight: 'bold',
                      color: '#00ff88'
                    }}>
                      {info.name || templateId}
                    </span>
                  </Space>
                  <Tag color="blue" icon={<BugOutlined />} style={{ fontSize: '11px', margin: 0 }}>{templateId}</Tag>
                </div>

                <Descriptions 
                  bordered 
                  size="small" 
                  column={2}
                  style={{ 
                    marginTop: '4px',
                    background: 'rgba(0, 0, 0, 0.3)',
                    fontSize: '12px'
                  }}
                >
                  {info.description && (
                    <Descriptions.Item label="描述" span={2}>
                      <div style={{ fontSize: '12px', lineHeight: '1.4', color: '#e0e0e0' }}>
                        {info.description}
                      </div>
                    </Descriptions.Item>
                  )}
                  
                  {vuln.host && (
                    <Descriptions.Item label="目标URL" span={2}>
                      <a href={vuln.host} target="_blank" rel="noopener noreferrer" 
                         style={{ color: '#40a9ff', fontSize: '12px' }}>
                        {vuln.host}
                      </a>
                    </Descriptions.Item>
                  )}
                  
                  {(vuln.matched || vuln['matched-at']) && (
                    <Descriptions.Item label="匹配位置" span={2}>
                      <code style={{ 
                        fontSize: '11px',
                        background: 'rgba(0, 0, 0, 0.5)',
                        padding: '3px 6px',
                        borderRadius: '3px',
                        display: 'block',
                        whiteSpace: 'pre-wrap',
                        wordBreak: 'break-all',
                        color: '#00ff88',
                        border: '1px solid rgba(0, 255, 136, 0.2)',
                        lineHeight: '1.3'
                      }}>
                        {vuln.matched || vuln['matched-at']}
                      </code>
                    </Descriptions.Item>
                  )}
                  
                  {info.tags && (
                    <Descriptions.Item label="标签" span={2}>
                      <Space wrap size={4}>
                        {(Array.isArray(info.tags) ? info.tags : info.tags.split(',')).map((tag: string, i: number) => (
                          <Tag key={i} style={{ fontSize: '10px', margin: 0, padding: '0 6px' }}>{tag}</Tag>
                        ))}
                      </Space>
                    </Descriptions.Item>
                  )}
                  
                  {info.classification && (
                    <Descriptions.Item label="分类" span={2}>
                      <Space wrap size={4}>
                        {Object.entries(info.classification).map(([key, value]: [string, any]) => (
                          <Tag key={key} color="purple" style={{ fontSize: '10px', margin: 0, padding: '0 6px' }}>
                            {key}: {Array.isArray(value) ? value.join(', ') : value}
                          </Tag>
                        ))}
                      </Space>
                    </Descriptions.Item>
                  )}
                  
                  {vuln.type && (
                    <Descriptions.Item label="类型">
                      <Tag color="geekblue" style={{ fontSize: '10px', margin: 0, padding: '0 6px' }}>{vuln.type}</Tag>
                    </Descriptions.Item>
                  )}
                  
                  {vuln.timestamp && (
                    <Descriptions.Item label="发现时间">
                      <span style={{ color: '#d0d0d0', fontSize: '11px' }}>
                        {new Date(vuln.timestamp).toLocaleString('zh-CN')}
                      </span>
                    </Descriptions.Item>
                  )}
                </Descriptions>
              </div>
            </List.Item>
          );
        }}
      />
    );
  };

  return (
    <Modal
      title={
        <Space>
          <SyncOutlined spin={loading} />
          <span>POC扫描任务 #{taskId}</span>
          {progress && (
            <Tag color={getStatusColor(progress.status)}>
              {getStatusText(progress.status)}
            </Tag>
          )}
        </Space>
      }
      open={visible}
      onCancel={onClose}
      width={900}
      footer={[
        progress && progress.status === 'running' && (
          <Button key="cancel" icon={<StopOutlined />} onClick={handleCancelTask} danger>
            取消任务
          </Button>
        ),
        (progress?.status === 'completed' || progress?.status === 'failed') && (
          <Button 
            key="rescan" 
            type="primary" 
            icon={<SyncOutlined />}
            onClick={async () => {
              try {
                if (!taskId) return;
                
                message.loading('正在提交重新扫描任务...', 0);
                
                // 获取原任务信息来重新提交
                const response = await apiService.poc.tasks.getResult(taskId);
                if (response.data.success && response.data.data.task) {
                  const originalTask = response.data.data.task;
                  
                  // 提交新的扫描任务
                  const newTaskResponse = await apiService.poc.tasks.submit({
                    target: originalTask.target,
                    poc_ids: JSON.parse(originalTask.poc_ids || '[]'),
                    task_name: `重新扫描 - ${originalTask.target}`,
                    severity_filter: originalTask.severity_filter,
                    fingerprint_result_id: originalTask.fingerprint_result_id
                  });
                  
                  if (newTaskResponse.data.success) {
                    message.destroy();
                    message.success('重新扫描任务已提交');
                    onClose(); // 关闭当前模态框
                  } else {
                    message.destroy();
                    message.error(newTaskResponse.data.message || '提交重新扫描任务失败');
                  }
                } else {
                  message.destroy();
                  message.error('获取原任务信息失败');
                }
              } catch (error) {
                message.destroy();
                console.error('重新扫描失败:', error);
                message.error('重新扫描失败');
              }
            }}
          >
            重新扫描
          </Button>
        ),
        <Button key="close" onClick={onClose}>
          关闭
        </Button>,
      ]}
    >
      {/* 进度显示 */}
      {progress && (
        <Space direction="vertical" style={{ width: '100%' }} size="large">
          <Progress 
            percent={progress.progress} 
            status={
              progress.status === 'completed' ? 'success' :
              progress.status === 'failed' ? 'exception' :
              'active'
            }
            strokeColor={{
              '0%': '#00ff88',
              '100%': '#1890ff',
            }}
          />

          <Row gutter={16}>
            <Col span={6}>
              <Statistic 
                title="扫描进度" 
                value={progress.progress} 
                suffix="%" 
                prefix={<SyncOutlined spin={progress.status === 'running'} />}
              />
            </Col>
            <Col span={6}>
              <Statistic 
                title="发现漏洞" 
                value={progress.vuln_count} 
                valueStyle={{ color: progress.vuln_count > 0 ? '#ff4d4f' : '#52c41a' }}
                prefix={<BugOutlined />}
              />
            </Col>
            <Col span={6}>
              <Statistic 
                title="总结果数" 
                value={progress.total_results} 
                prefix={<CheckCircleOutlined />}
              />
            </Col>
            <Col span={6}>
              <Statistic 
                title="状态" 
                value={getStatusText(progress.status)} 
                valueStyle={{ fontSize: '16px' }}
              />
            </Col>
          </Row>

          {progress.error_message && (
            <Alert
              message="错误信息"
              description={progress.error_message}
              type="error"
              showIcon
            />
          )}
        </Space>
      )}

      {/* 结果显示 */}
      {result && result.task && (
        <div style={{ marginTop: '20px' }}>
          {result.task.vuln_count > 0 ? (
            <Alert
              message={`发现 ${result.task.vuln_count} 个漏洞！`}
              type="error"
              showIcon
              icon={<WarningOutlined />}
              style={{ marginBottom: '16px' }}
            />
          ) : (
            <Alert
              message="扫描完成，未发现漏洞"
              type="success"
              showIcon
              style={{ marginBottom: '16px' }}
            />
          )}

          <Collapse defaultActiveKey={result.task.vuln_count > 0 ? ['vulnerabilities'] : []}>
            {result.task.vuln_count > 0 && (
              <Panel 
                header={
                  <Space>
                    <WarningOutlined style={{ color: '#ff4d4f' }} />
                    <span style={{ fontWeight: 'bold' }}>检测到的漏洞 ({result.task.vuln_count})</span>
                    <Tag color="red">HIGH RISK</Tag>
                  </Space>
                } 
                key="vulnerabilities"
              >
                {renderVulnerabilities()}
              </Panel>
            )}

            <Panel header="任务详情" key="details">
              <Descriptions bordered size="small" column={2}>
                <Descriptions.Item label="任务ID">{result.task.id}</Descriptions.Item>
                <Descriptions.Item label="任务名称">{result.task.task_name || '-'}</Descriptions.Item>
                <Descriptions.Item label="目标URL" span={2}>{result.task.target}</Descriptions.Item>
                <Descriptions.Item label="POC数量">{result.task.poc_count}</Descriptions.Item>
                <Descriptions.Item label="执行时长">{result.task.execution_time?.toFixed(2)}秒</Descriptions.Item>
                <Descriptions.Item label="开始时间" span={2}>
                  {result.task.start_time ? new Date(result.task.start_time).toLocaleString('zh-CN') : '-'}
                </Descriptions.Item>
                <Descriptions.Item label="结束时间" span={2}>
                  {result.task.end_time ? new Date(result.task.end_time).toLocaleString('zh-CN') : '-'}
                </Descriptions.Item>
              </Descriptions>
            </Panel>

            {result.task.command && (
              <Panel header="执行命令" key="command">
                <code style={{
                  display: 'block',
                  padding: '12px',
                  background: 'rgba(0, 0, 0, 0.6)',
                  borderRadius: '4px',
                  wordBreak: 'break-all',
                  color: '#00ff88',
                  fontFamily: 'Monaco, Consolas, "Courier New", monospace',
                  fontSize: '13px',
                  border: '1px solid rgba(0, 255, 136, 0.3)',
                }}>
                  {result.task.command}
                </code>
              </Panel>
            )}
          </Collapse>
        </div>
      )}
    </Modal>
  );
};

export default POCAsyncScanModal;
