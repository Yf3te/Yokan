'use client';

import React, { useState, useEffect } from 'react';
import {
  Modal,
  Tabs,
  Card,
  Table,
  Tag,
  Progress,
  Timeline,
  Typography,
  Row,
  Col,
  Statistic,
  Spin,
  Alert,
  Empty,
  Button,
  App
} from 'antd';
import {
  CheckCircleOutlined,
  ClockCircleOutlined,
  ExclamationCircleOutlined,
  CloseCircleOutlined,
  ReloadOutlined,
  DownloadOutlined
} from '@ant-design/icons';
import apiService from '../app/api/apiService';
import { copyTextToClipboard } from '@/utils/clipboard';

const { TabPane } = Tabs;
const { Text, Title } = Typography;

interface ExecutionResultsModalProps {
  visible: boolean;
  onClose: () => void;
  executionId: string;
}

interface ExecutionData {
  id: number;
  chain_id: number;
  chain_name: string;
  target: string;
  status: string;
  current_module: string;
  total_modules: number;
  completed_modules: number;
  start_time: string;
  end_time: string;
  results: Record<string, any>;
  logs: Array<{
    timestamp: string;
    level: string;
    module: string;
    message: string;
    data?: any;
  }>;
}

export default function ExecutionResultsModal({ visible, onClose, executionId }: ExecutionResultsModalProps) {
  const { message } = App.useApp();
  const [loading, setLoading] = useState(false);
  const [executionData, setExecutionData] = useState<ExecutionData | null>(null);
  const [refreshing, setRefreshing] = useState(false);

  useEffect(() => {
    if (visible && executionId) {
      loadExecutionData();
      // 如果执行还在进行中，设置定时刷新
      const interval = setInterval(() => {
        if (executionData?.status === 'running' || executionData?.status === 'pending') {
          refreshExecutionData();
        }
      }, 2000);
      return () => clearInterval(interval);
    }
  }, [visible, executionId]);

  const loadExecutionData = async () => {
    setLoading(true);
    try {
      const response = await apiService.attackChains.getExecutionStatus(executionId);
      if (response.success) {
        setExecutionData(response.data);
      } else {
        message.error('获取执行数据失败: ' + response.message);
      }
    } catch (error) {
      console.error('获取执行数据失败:', error);
      message.error('获取执行数据失败');
    } finally {
      setLoading(false);
    }
  };

  const refreshExecutionData = async () => {
    setRefreshing(true);
    try {
      const response = await apiService.attackChains.getExecutionStatus(executionId);
      if (response.success) {
        setExecutionData(response.data);
      }
    } catch (error) {
      console.error('刷新执行数据失败:', error);
    } finally {
      setRefreshing(false);
    }
  };

  const getStatusIcon = (status: string) => {
    switch (status) {
      case 'completed':
        return <CheckCircleOutlined style={{ color: 'var(--primary)' }} />;
      case 'running':
        return <ClockCircleOutlined style={{ color: '#1890ff' }} />;
      case 'failed':
        return <CloseCircleOutlined style={{ color: '#ff4d4f' }} />;
      case 'pending':
        return <ExclamationCircleOutlined style={{ color: '#faad14' }} />;
      default:
        return <ClockCircleOutlined />;
    }
  };

  const getStatusColor = (status: string) => {
    switch (status) {
      case 'completed': return 'success';
      case 'running': return 'processing';
      case 'failed': return 'error';
      case 'pending': return 'warning';
      default: return 'default';
    }
  };

  const renderOverview = () => {
    if (!executionData) return null;

    const progress = executionData.total_modules > 0 
      ? (executionData.completed_modules / executionData.total_modules) * 100 
      : 0;

    return (
      <div>
        <Row gutter={16} style={{ marginBottom: 16 }}>
          <Col span={6}>
            <Statistic 
              title="执行状态" 
              value={executionData.status}
              prefix={getStatusIcon(executionData.status)}
              valueStyle={{ color: getStatusColor(executionData.status) === 'success' ? '#3f8600' : 
                                   getStatusColor(executionData.status) === 'error' ? '#cf1322' : 
                                   getStatusColor(executionData.status) === 'processing' ? '#1890ff' : '#d48806' }}
            />
          </Col>
          <Col span={6}>
            <Statistic title="目标" value={executionData.target} />
          </Col>
          <Col span={6}>
            <Statistic title="总模块数" value={executionData.total_modules} />
          </Col>
          <Col span={6}>
            <Statistic title="已完成" value={executionData.completed_modules} />
          </Col>
        </Row>

        <div style={{ marginBottom: 16 }}>
          <Text strong>执行进度</Text>
          <Progress 
            percent={Math.round(progress)} 
            status={executionData.status === 'failed' ? 'exception' : 
                   executionData.status === 'completed' ? 'success' : 'active'}
            format={() => `${executionData.completed_modules}/${executionData.total_modules}`}
          />
        </div>

        {executionData.current_module && (
          <Alert
            message={`当前执行模块: ${executionData.current_module}`}
            type="info"
            showIcon
            style={{ marginBottom: 16 }}
          />
        )}

        <Row gutter={16}>
          <Col span={12}>
            <Card title="开始时间" size="small">
              {executionData.start_time ? new Date(executionData.start_time).toLocaleString() : '未开始'}
            </Card>
          </Col>
          <Col span={12}>
            <Card title="结束时间" size="small">
              {executionData.end_time ? new Date(executionData.end_time).toLocaleString() : '执行中'}
            </Card>
          </Col>
        </Row>
      </div>
    );
  };

  const renderResults = () => {
    if (!executionData?.results) {
      return <Empty description="暂无结果数据" />;
    }

    const results = executionData.results;
    
    return (
      <div>
        {Object.keys(results).map(moduleName => {
          const moduleResults = results[moduleName];
          
          if (Array.isArray(moduleResults)) {
            return (
              <Card 
                key={moduleName} 
                title={`${moduleName} (${moduleResults.length} 条数据)`}
                style={{ marginBottom: 16 }}
                extra={
                  <Button 
                    size="small" 
                    onClick={() => showRawOutput(moduleName, moduleResults)}
                  >
                    查看原始输出
                  </Button>
                }
              >
                <div style={{ maxHeight: 300, overflow: 'auto' }}>
                  {moduleResults.map((result, index) => (
                    <div key={index} style={{ 
                      padding: 8, 
                      margin: '4px 0',
                      background: '#f6f6f6',
                      borderRadius: 4,
                      fontFamily: 'monospace',
                      fontSize: '12px',
                      borderLeft: '3px solid #1890ff'
                    }}>
                      {typeof result === 'object' ? (
                        <div>
                          {result.tool && <Tag color="blue">{result.tool}</Tag>}
                          {result.success !== undefined && (
                            <Tag color={result.success ? 'green' : 'red'}>
                              {result.success ? '成功' : '失败'}
                            </Tag>
                          )}
                          
                          {/* 特殊处理指纹识别结果 */}
                          {result.data && result.data.results && Array.isArray(result.data.results) ? (
                            <div style={{ marginTop: 8 }}>
                              {result.data.results.map((urlResult: any, idx: number) => (
                                <Card key={idx} size="small" style={{ marginBottom: 8 }}>
                                  <div style={{ marginBottom: 4 }}>
                                    <Text strong>{urlResult.url}</Text>
                                    {urlResult.status && (
                                      <Tag color={urlResult.status === 'success' ? 'green' : 'red'} style={{ marginLeft: 8 }}>
                                        {urlResult.status}
                                      </Tag>
                                    )}
                                  </div>
                                  
                                  {urlResult.title && (
                                    <div style={{ fontSize: '12px', color: '#666', marginBottom: 4 }}>
                                      标题: {urlResult.title}
                                    </div>
                                  )}
                                  
                                  {urlResult.server && (
                                    <div style={{ fontSize: '12px', color: '#666', marginBottom: 4 }}>
                                      服务器: {urlResult.server}
                                    </div>
                                  )}
                                  
                                  {urlResult.technologies && Array.isArray(urlResult.technologies) && (
                                    <div style={{ marginTop: 8 }}>
                                      <Text style={{ fontSize: '12px', fontWeight: 'bold' }}>识别到的技术:</Text>
                                      {urlResult.technologies.map((tech: any, techIdx: number) => (
                                        <div key={techIdx} style={{ 
                                          marginLeft: 16, 
                                          marginTop: 4,
                                          padding: 4,
                                          background: '#f0f0f0',
                                          borderRadius: 4,
                                          fontSize: '11px'
                                        }}>
                                          <Tag color="blue">{tech.name}</Tag>
                                          {tech.version && <span>版本: {tech.version}</span>}
                                          {tech.category && <Tag color="green" style={{ marginLeft: 4 }}>{tech.category}</Tag>}
                                          {tech.confidence && <span style={{ marginLeft: 8, color: '#999' }}>置信度: {tech.confidence}%</span>}
                                          {tech.evidence && (
                                            <div style={{ marginTop: 2, color: '#666', fontSize: '10px' }}>
                                              证据: {tech.evidence}
                                            </div>
                                          )}
                                        </div>
                                      ))}
                                    </div>
                                  )}
                                </Card>
                              ))}
                            </div>
                          ) : (
                            <div style={{ marginTop: 4 }}>
                              {typeof result.data === 'string' ? result.data : JSON.stringify(result.data, null, 2)}
                            </div>
                          )}
                          
                          {result.execution_time && (
                            <Text type="secondary" style={{ fontSize: '10px' }}>
                              耗时: {result.execution_time}
                            </Text>
                          )}
                        </div>
                      ) : (
                        String(result)
                      )}
                    </div>
                  ))}
                </div>
              </Card>
            );
          } else if (typeof moduleResults === 'object') {
            return (
              <Card 
                key={moduleName} 
                title={moduleName} 
                style={{ marginBottom: 16 }}
                extra={
                  <Button 
                    size="small" 
                    onClick={() => showRawOutput(moduleName, moduleResults)}
                  >
                    查看原始输出
                  </Button>
                }
              >
                <pre style={{ 
                  background: '#f6f6f6',
                  padding: 12,
                  borderRadius: 4,
                  overflow: 'auto',
                  maxHeight: 300,
                  fontSize: '12px'
                }}>
                  {JSON.stringify(moduleResults, null, 2)}
                </pre>
              </Card>
            );
          } else {
            return (
              <Card key={moduleName} title={moduleName} style={{ marginBottom: 16 }}>
                <Text>{String(moduleResults)}</Text>
              </Card>
            );
          }
        })}
      </div>
    );
  };

  const showRawOutput = (moduleName: string, data: any) => {
    const rawContent = typeof data === 'string' ? data : JSON.stringify(data, null, 2);
    
    Modal.info({
      title: `${moduleName} - 原始输出`,
      width: 1000,
      content: (
        <div>
          <div style={{ marginBottom: 16 }}>
            <Button 
              size="small" 
              onClick={async () => {
                const ok = await copyTextToClipboard(rawContent);
                ok ? message.success('已复制到剪贴板') : message.error('复制失败');
              }}
            >
              复制到剪贴板
            </Button>
            <Button 
              size="small" 
              style={{ marginLeft: 8 }}
              onClick={() => {
                const blob = new Blob([rawContent], { type: 'text/plain' });
                const url = URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = `${moduleName}_output_${new Date().toISOString().split('T')[0]}.txt`;
                document.body.appendChild(a);
                a.click();
                document.body.removeChild(a);
                URL.revokeObjectURL(url);
                message.success('原始输出已导出');
              }}
            >
              导出为文件
            </Button>
          </div>
          <pre style={{
            background: '#f6f6f6',
            padding: 16,
            borderRadius: 4,
            overflow: 'auto',
            maxHeight: 500,
            fontSize: '12px',
            fontFamily: 'Courier New, monospace',
            whiteSpace: 'pre-wrap',
            wordBreak: 'break-all'
          }}>
            {rawContent}
          </pre>
        </div>
      )
    });
  };

  const renderRawOutput = () => {
    if (!executionData?.results) {
      return <Empty description="暂无原始输出数据" />;
    }

    const results = executionData.results;
    
    return (
      <div>
        <Alert
          message="原始输出数据"
          description="这里显示所有工具的完整原始输出，包含详细的执行信息和数据结果"
          type="info"
          showIcon
          style={{ marginBottom: 16 }}
        />
        
        {Object.keys(results).map(moduleName => {
          const moduleResults = results[moduleName];
          const rawContent = typeof moduleResults === 'string' ? moduleResults : JSON.stringify(moduleResults, null, 2);
          
          return (
            <Card 
              key={moduleName} 
              title={`${moduleName} - 原始输出`}
              style={{ marginBottom: 16 }}
              size="small"
              extra={
                <div>
                  <Button 
                    size="small" 
                    onClick={async () => {
                      const ok = await copyTextToClipboard(rawContent);
                      ok ? message.success('已复制到剪贴板') : message.error('复制失败');
                    }}
                    style={{ marginRight: 8 }}
                  >
                    复制
                  </Button>
                  <Button 
                    size="small" 
                    onClick={() => {
                      const blob = new Blob([rawContent], { type: 'text/plain' });
                      const url = URL.createObjectURL(blob);
                      const a = document.createElement('a');
                      a.href = url;
                      a.download = `${moduleName}_raw_output_${new Date().toISOString().split('T')[0]}.txt`;
                      document.body.appendChild(a);
                      a.click();
                      document.body.removeChild(a);
                      URL.revokeObjectURL(url);
                      message.success('原始输出已导出');
                    }}
                  >
                    导出
                  </Button>
                </div>
              }
            >
              <div style={{ 
                background: '#0a0a0a', 
                padding: 16, 
                borderRadius: 4,
                maxHeight: 400,
                overflow: 'auto'
              }}>
                <pre style={{
                  margin: 0,
                  fontSize: '11px',
                  fontFamily: 'Courier New, Monaco, monospace',
                  color: 'var(--primary)',
                  whiteSpace: 'pre-wrap',
                  wordBreak: 'break-all',
                  lineHeight: '1.4'
                }}>
                  {rawContent}
                </pre>
              </div>
              
              {Array.isArray(moduleResults) && (
                <div style={{ 
                  marginTop: 8, 
                  padding: 8, 
                  background: '#f0f0f0', 
                  borderRadius: 4,
                  fontSize: '12px',
                  color: '#666'
                }}>
                  📊 数据统计: 共 {moduleResults.length} 条记录
                  {moduleResults.length > 0 && (
                    <div style={{ marginTop: 4 }}>
                      🔧 工具信息: {moduleResults.map((item: any) => item.tool || '未知工具').filter((v, i, a) => a.indexOf(v) === i).join(', ')}
                    </div>
                  )}
                </div>
              )}
            </Card>
          );
        })}
        
        <Card title="完整执行输出" size="small" style={{ marginTop: 16 }}>
          <Button 
            type="primary" 
            onClick={() => {
              const fullOutput = JSON.stringify({
                execution_info: {
                  chain_name: executionData.chain_name,
                  target: executionData.target,
                  status: executionData.status,
                  start_time: executionData.start_time,
                  end_time: executionData.end_time
                },
                raw_results: results,
                logs: executionData.logs
              }, null, 2);
              
              const blob = new Blob([fullOutput], { type: 'application/json' });
              const url = URL.createObjectURL(blob);
              const a = document.createElement('a');
              a.href = url;
              a.download = `complete_execution_output_${new Date().toISOString().split('T')[0]}.json`;
              document.body.appendChild(a);
              a.click();
              document.body.removeChild(a);
              URL.revokeObjectURL(url);
              message.success('完整输出已导出为JSON文件');
            }}
            style={{ marginRight: 8 }}
          >
            导出完整输出 (JSON)
          </Button>
          <Button 
            onClick={() => {
              const textOutput = Object.keys(results).map(moduleName => {
                const moduleResults = results[moduleName];
                const content = typeof moduleResults === 'string' ? moduleResults : JSON.stringify(moduleResults, null, 2);
                return `=== ${moduleName} ===\n${content}\n\n`;
              }).join('');
              
              const blob = new Blob([textOutput], { type: 'text/plain' });
              const url = URL.createObjectURL(blob);
              const a = document.createElement('a');
              a.href = url;
              a.download = `complete_execution_output_${new Date().toISOString().split('T')[0]}.txt`;
              document.body.appendChild(a);
              a.click();
              document.body.removeChild(a);
              URL.revokeObjectURL(url);
              message.success('完整输出已导出为文本文件');
            }}
          >
            导出完整输出 (TXT)
          </Button>
        </Card>
      </div>
    );
  };

  const renderLogs = () => {
    if (!executionData?.logs || executionData.logs.length === 0) {
      return <Empty description="暂无日志数据" />;
    }

    return (
      <Timeline mode="left" style={{ marginTop: 16 }}>
        {executionData.logs.map((log, index) => {
          const getLogColor = (level: string) => {
            switch (level) {
              case 'error': return 'red';
              case 'warning': return 'orange';
              case 'info': return 'blue';
              default: return 'gray';
            }
          };

          return (
            <Timeline.Item 
              key={index}
              color={getLogColor(log.level)}
              label={<Text type="secondary">{new Date(log.timestamp).toLocaleTimeString()}</Text>}
            >
              <div>
                <Tag color={getLogColor(log.level)}>{log.level.toUpperCase()}</Tag>
                <Text strong>[{log.module}]</Text> {log.message}
                {log.data && (
                  <pre style={{ 
                    background: '#f6f6f6',
                    padding: 8,
                    marginTop: 8,
                    borderRadius: 4,
                    fontSize: '11px'
                  }}>
                    {JSON.stringify(log.data, null, 2)}
                  </pre>
                )}
              </div>
            </Timeline.Item>
          );
        })}
      </Timeline>
    );
  };

  const exportResults = () => {
    if (!executionData) return;
    
    const exportData = {
      execution_info: {
        id: executionData.id,
        chain_name: executionData.chain_name,
        target: executionData.target,
        status: executionData.status,
        start_time: executionData.start_time,
        end_time: executionData.end_time,
        progress: `${executionData.completed_modules}/${executionData.total_modules}`
      },
      results: executionData.results,
      logs: executionData.logs
    };

    const blob = new Blob([JSON.stringify(exportData, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `execution_${executionId}_${new Date().toISOString().split('T')[0]}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    
    message.success('执行结果已导出');
  };

  return (
    <Modal
      title={
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <span>执行结果详情 - {executionData?.chain_name}</span>
          <div>
            <Button 
              icon={<ReloadOutlined />} 
              onClick={refreshExecutionData} 
              loading={refreshing}
              style={{ marginRight: 8 }}
            >
              刷新
            </Button>
            <Button 
              icon={<DownloadOutlined />} 
              onClick={exportResults}
              disabled={!executionData}
            >
              导出
            </Button>
          </div>
        </div>
      }
      open={visible}
      onCancel={onClose}
      width={1200}
      footer={[
        <Button key="close" onClick={onClose}>
          关闭
        </Button>
      ]}
    >
      <Spin spinning={loading}>
        {executionData ? (
          <Tabs defaultActiveKey="overview">
            <TabPane tab="执行概览" key="overview">
              {renderOverview()}
            </TabPane>
            <TabPane tab="收集结果" key="results">
              {renderResults()}
            </TabPane>
            <TabPane tab="原始输出" key="raw">
              {renderRawOutput()}
            </TabPane>
            <TabPane tab="执行日志" key="logs">
              {renderLogs()}
            </TabPane>
          </Tabs>
        ) : (
          <div style={{ textAlign: 'center', padding: 50 }}>
            <Empty description="无执行数据" />
          </div>
        )}
      </Spin>
    </Modal>
  );
}
