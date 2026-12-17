'use client';

import React, { useState, useEffect, useRef, useCallback } from 'react';
import { 
  App,
  Card, 
  Table, 
  Tag, 
  Button, 
  Space, 
  Progress, 
  Alert, 
  Badge,
  Tooltip,
  Modal,
  Descriptions,
  List,
  Typography,
  Row,
  Col,
  Statistic
} from 'antd';
import { 
  SearchOutlined, 
  DeleteOutlined, 
  EyeOutlined, 
  StopOutlined,
  ExclamationCircleOutlined,
  CheckCircleOutlined,
  SyncOutlined
} from '@ant-design/icons';
import apiService from '../../api/apiService';
import { usePersistentStateEx } from '@/hooks/usePersistentState';
import {
  DEFAULT_DUPLICATE_DETECTION_PROGRESS,
  DuplicateDetectionProgress,
  buildDuplicateDetectionResultProgress,
  isDuplicateDetectionActive,
  normalizeDuplicateDetectionProgress,
  shouldRetryDuplicateDetection,
} from './pocDuplicateDetectorModel';

const { Text, Title } = Typography;
interface POCDuplicateDetectorProps {
  onDetectionComplete?: (duplicates: DuplicateGroup[]) => void;
}

interface DuplicateGroup {
  id: string;
  template_id: string;
  name: string;
  severity: string;
  duplicate_count: number;
  poc_ids: number[];
  poc_details: POCDetail[];
  similarity_score: number;
  duplicate_reasons: string[];
}

interface POCDetail {
  id: number;
  name: string;
  severity: string;
  author?: string;
  tags: string[];
  created_at: string;
  file_path?: string;
  template_id?: string;
}

const POCDuplicateDetector: React.FC<POCDuplicateDetectorProps> = ({ 
  onDetectionComplete 
}) => {
  const { message, modal } = App.useApp();
  const [duplicates, setDuplicates] = usePersistentStateEx<DuplicateGroup[]>(
    'poc-duplicate-detector:duplicates',
    [],
    { driver: 'indexeddb', debounceMs: 500, compress: true },
  );
  const [detecting, setDetecting, , detectingMeta] = usePersistentStateEx<boolean>(
    'poc-duplicate-detector:detecting',
    false,
    { driver: 'indexeddb', debounceMs: 0 },
  );
  const [progress, setProgress] = usePersistentStateEx<DuplicateDetectionProgress>(
    'poc-duplicate-detector:progress',
    DEFAULT_DUPLICATE_DETECTION_PROGRESS,
    { driver: 'indexeddb', debounceMs: 200 },
  );
  const [selectedGroup, setSelectedGroup] = useState<DuplicateGroup | null>(null);
  const [detailModalVisible, setDetailModalVisible] = useState(false);
  const [stats, setStats] = usePersistentStateEx(
    'poc-duplicate-detector:stats',
    {
      totalPOCs: 0,
      duplicateGroups: 0,
      duplicatePOCs: 0,
      savedSpace: 0
    },
    { driver: 'indexeddb', debounceMs: 500 },
  );
  const streamAbortRef = useRef<AbortController | null>(null);
  const reconnectTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const latestProgressRef = useRef(progress);
  const startDetectionRef = useRef<(resuming?: boolean) => void>(() => {});

  useEffect(() => {
    latestProgressRef.current = progress;
  }, [progress]);

  const clearReconnectTimer = useCallback(() => {
    if (reconnectTimerRef.current) {
      clearTimeout(reconnectTimerRef.current);
      reconnectTimerRef.current = null;
    }
  }, []);

  const closeEventSource = useCallback(() => {
    if (streamAbortRef.current) {
      streamAbortRef.current.abort();
      streamAbortRef.current = null;
    }
  }, []);

  const scheduleReconnect = useCallback(() => {
    if (reconnectTimerRef.current) {
      return;
    }
    reconnectTimerRef.current = setTimeout(() => {
      reconnectTimerRef.current = null;
      if (isDuplicateDetectionActive(true, latestProgressRef.current)) {
        startDetectionRef.current(true);
      }
    }, 3000);
  }, []);

  // 开始重复检测
  const startDuplicateDetection = useCallback((resuming = false) => {
    clearReconnectTimer();
    closeEventSource();
    setDetecting(true);
    setProgress(prev => resuming
      ? {
        ...prev,
        status: prev.status === 'idle' ? 'starting' : prev.status,
        message: prev.message || '正在恢复检测连接...',
      }
      : {
        current: 0,
        total: 0,
        status: 'starting',
        message: '正在初始化检测...',
        found_duplicates: 0
      });

    const controller = new AbortController();
    streamAbortRef.current = controller;

    apiService.poc.checkDuplicatesStream({
      signal: controller.signal,
      onMalformedEvent: (error: Error) => {
        console.error('解析SSE数据失败:', error);
      },
      onEvent: (data: any) => {
        if (data.type === 'start' || data.type === 'info') {
          setProgress(prev => ({
            ...prev,
            status: 'running',
            message: data.message || prev.message,
          }));
        } else if (data.type === 'progress') {
          setProgress(prev => normalizeDuplicateDetectionProgress(data, prev));
        } else if (data.type === 'duplicate') {
          setProgress(prev => ({
            ...prev,
            status: 'running',
            message: data.message || prev.message,
            found_duplicates: prev.found_duplicates + 1,
          }));
        } else if (data.type === 'result') {
          // 检测完成，设置结果
          setDuplicates(data.duplicates || []);
          setStats({
            totalPOCs: data.stats?.total_pocs || 0,
            duplicateGroups: data.duplicates?.length || 0,
            duplicatePOCs: data.stats?.duplicate_pocs || 0,
            savedSpace: data.stats?.saved_space || 0
          });
          
          if (onDetectionComplete) {
            onDetectionComplete(data.duplicates || []);
          }
          
          message.success(`检测完成！发现 ${data.duplicates?.length || 0} 组重复POC`);
          setDetecting(false);
          setProgress(prev => buildDuplicateDetectionResultProgress(data, prev));
          if (streamAbortRef.current === controller) {
            streamAbortRef.current = null;
          }
        } else if (data.type === 'error') {
          if (shouldRetryDuplicateDetection(data.message)) {
            setProgress(prev => ({
              ...prev,
              status: 'running',
              message: data.message || '已有检测任务在进行中，稍后自动恢复连接...',
            }));
            if (streamAbortRef.current === controller) {
              streamAbortRef.current = null;
            }
            scheduleReconnect();
            return;
          }
          const errorMessage = data.message || '检测过程中发生错误';
          message.error(errorMessage);
          setDetecting(false);
          setProgress(prev => ({
            ...prev,
            status: 'failed',
            message: errorMessage,
          }));
          if (streamAbortRef.current === controller) {
            streamAbortRef.current = null;
          }
        }
      },
    }).then(() => {
      if (controller.signal.aborted) {
        return;
      }
      if (streamAbortRef.current === controller) {
        streamAbortRef.current = null;
      }
    }).catch((error: any) => {
      if (controller.signal.aborted || error?.name === 'AbortError') {
        return;
      }
      const errorMessage = error?.message || '检测连接中断';
      console.error('启动重复检测失败:', error);
      if (/认证|令牌|未授权|401|Token/i.test(errorMessage)) {
        message.error(errorMessage);
        setDetecting(false);
        setProgress(prev => ({
          ...prev,
          status: 'failed',
          message: errorMessage,
        }));
        return;
      }
      setProgress(prev => ({
        ...prev,
        status: 'running',
        message: `${errorMessage}，正在尝试恢复...`,
      }));
      scheduleReconnect();
    });
  }, [
    clearReconnectTimer,
    closeEventSource,
    message,
    onDetectionComplete,
    scheduleReconnect,
    setDetecting,
    setDuplicates,
    setProgress,
    setStats,
  ]);

  useEffect(() => {
    startDetectionRef.current = startDuplicateDetection;
  }, [startDuplicateDetection]);

  useEffect(() => {
    if (!detectingMeta.hydrated) {
      return;
    }
    if (
      isDuplicateDetectionActive(detecting, progress) &&
      !streamAbortRef.current &&
      !reconnectTimerRef.current
    ) {
      startDuplicateDetection(true);
    }
  }, [detecting, detectingMeta.hydrated, progress, startDuplicateDetection]);

  // 停止检测
  const stopDetection = () => {
    clearReconnectTimer();
    closeEventSource();
    setDetecting(false);
    setProgress({
      current: 0,
      total: 0,
      status: 'stopped',
      message: '检测已停止',
      found_duplicates: 0
    });
  };

  // 删除重复POC组
  const deleteDuplicateGroup = async (group: DuplicateGroup) => {
    modal.confirm({
      title: '确认删除重复POC',
      icon: <ExclamationCircleOutlined />,
      content: (
        <div>
          <p>将删除以下重复的POC，保留第一个：</p>
          <List
            size="small"
            dataSource={group.poc_details.slice(1)} // 跳过第一个
            renderItem={(poc) => (
              <List.Item>
                <Text delete>{poc.name}</Text>
                <Tag color="red">删除</Tag>
              </List.Item>
            )}
          />
          <p style={{ marginTop: 8, color: '#666' }}>
            保留：<Text strong>{group.poc_details[0]?.name}</Text>
          </p>
        </div>
      ),
      onOk: async () => {
        try {
          // 删除除第一个外的所有POC
          const deleteIds = group.poc_ids.slice(1);
          
          for (const id of deleteIds) {
            await apiService.poc.delete(id);
          }
          
          message.success(`已删除 ${deleteIds.length} 个重复POC`);
          
          // 从列表中移除该组
          setDuplicates(prev => prev.filter(d => d.id !== group.id));
          
          // 更新统计
          setStats(prev => ({
            ...prev,
            duplicateGroups: prev.duplicateGroups - 1,
            duplicatePOCs: prev.duplicatePOCs - deleteIds.length
          }));
          
        } catch (error) {
          console.error('删除重复POC失败:', error);
          message.error('删除重复POC失败');
        }
      },
    });
  };

  // 查看重复组详情
  const viewGroupDetail = (group: DuplicateGroup) => {
    setSelectedGroup(group);
    setDetailModalVisible(true);
  };

  // 获取严重性颜色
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
      title: 'POC名称',
      dataIndex: 'name',
      key: 'name',
      width: 300,
      render: (name: string, group: DuplicateGroup) => (
        <div>
          <Text strong>{name}</Text>
          <br />
          <Text type="secondary" style={{ fontSize: '12px' }}>
            模板ID: {group.template_id}
          </Text>
        </div>
      ),
    },
    {
      title: '严重性',
      dataIndex: 'severity',
      key: 'severity',
      width: 100,
      render: (severity: string) => (
        <Tag color={getSeverityColor(severity)}>
          {severity.toUpperCase()}
        </Tag>
      ),
    },
    {
      title: '重复数量',
      dataIndex: 'duplicate_count',
      key: 'duplicate_count',
      width: 100,
      render: (count: number) => (
        <Badge count={count} style={{ backgroundColor: '#f50' }} />
      ),
    },
    {
      title: '相似度',
      dataIndex: 'similarity_score',
      key: 'similarity_score',
      width: 120,
      render: (score: number) => (
        <div>
          <Progress 
            percent={Math.round(score * 100)} 
            size="small" 
            strokeColor={score > 0.9 ? '#f50' : score > 0.7 ? '#fa8c16' : '#52c41a'}
          />
          <Text style={{ fontSize: '12px' }}>{(score * 100).toFixed(1)}%</Text>
        </div>
      ),
    },
    {
      title: '重复原因',
      dataIndex: 'duplicate_reasons',
      key: 'duplicate_reasons',
      width: 200,
      render: (reasons: string[]) => (
        <Space wrap>
          {reasons?.slice(0, 2).map(reason => (
            <Tag key={reason} color="orange">
              {reason}
            </Tag>
          ))}
          {reasons?.length > 2 && (
            <Tooltip title={reasons.slice(2).join(', ')}>
              <Tag>+{reasons.length - 2}</Tag>
            </Tooltip>
          )}
        </Space>
      ),
    },
    {
      title: '操作',
      key: 'actions',
      width: 200,
      render: (_: any, group: DuplicateGroup) => (
        <Space>
          <Button
            type="primary"
            size="small"
            icon={<EyeOutlined />}
            onClick={() => viewGroupDetail(group)}
          >
            查看详情
          </Button>
          <Button
            type="primary"
            danger
            size="small"
            icon={<DeleteOutlined />}
            onClick={() => deleteDuplicateGroup(group)}
          >
            删除重复
          </Button>
        </Space>
      ),
    },
  ];

  // POC详情表格列
  const pocDetailColumns = [
    {
      title: '序号',
      key: 'index',
      width: 60,
      render: (_: any, __: any, index: number) => (
        <Badge 
          count={index + 1} 
          style={{ 
            backgroundColor: index === 0 ? '#52c41a' : '#f50',
          }}
        />
      ),
    },
    {
      title: 'POC名称',
      dataIndex: 'name',
      key: 'name',
      width: 250,
      render: (name: string, _: any, index: number) => (
        <Text strong={index === 0} delete={index > 0}>
          {name}
          {index === 0 && <Tag color="green" style={{ marginLeft: 8 }}>保留</Tag>}
          {index > 0 && <Tag color="red" style={{ marginLeft: 8 }}>删除</Tag>}
        </Text>
      ),
    },
    {
      title: '作者',
      dataIndex: 'author',
      key: 'author',
      width: 120,
    },
    {
      title: '创建时间',
      dataIndex: 'created_at',
      key: 'created_at',
      width: 150,
      render: (time: string) => (
        <Text style={{ fontSize: '12px' }}>
          {new Date(time).toLocaleDateString()}
        </Text>
      ),
    },
    {
      title: '标签',
      dataIndex: 'tags',
      key: 'tags',
      render: (tags: string[]) => (
        <Space wrap>
          {tags?.slice(0, 3).map(tag => (
            <Tag key={tag}>{tag}</Tag>
          ))}
          {tags?.length > 3 && <Tag>+{tags.length - 3}</Tag>}
        </Space>
      ),
    },
  ];

  // 清理资源
  useEffect(() => {
    return () => {
      clearReconnectTimer();
      closeEventSource();
    };
  }, [clearReconnectTimer, closeEventSource]);

  return (
    <Card
      title={
        <Space>
          <SearchOutlined />
          POC去重检测
          {duplicates.length > 0 && (
            <Badge count={duplicates.length} style={{ backgroundColor: '#f50' }} />
          )}
        </Space>
      }
      extra={
        <Space>
          {!detecting ? (
            <Button
              type="primary"
              icon={<SearchOutlined />}
              onClick={() => startDuplicateDetection(false)}
            >
              开始检测
            </Button>
          ) : (
            <Button
              danger
              icon={<StopOutlined />}
              onClick={stopDetection}
            >
              停止检测
            </Button>
          )}
        </Space>
      }
      style={{ height: '100%', display: 'flex', flexDirection: 'column', overflow: 'hidden' }}
      styles={{ body: { flex: 1, display: 'flex', flexDirection: 'column', overflow: 'hidden' } }}
    >
      {/* 统计信息 */}
      {stats.totalPOCs > 0 && (
        <Row gutter={16} style={{ marginBottom: 16, flexShrink: 0 }}>
          <Col span={6}>
            <Statistic title="总POC数量" value={stats.totalPOCs} />
          </Col>
          <Col span={6}>
            <Statistic title="重复组数" value={stats.duplicateGroups} />
          </Col>
          <Col span={6}>
            <Statistic title="重复POC数" value={stats.duplicatePOCs} />
          </Col>
          <Col span={6}>
            <Statistic
              title="可节省空间"
              value={stats.savedSpace}
              suffix="KB"
              valueStyle={{ color: '#3f8600' }}
            />
          </Col>
        </Row>
      )}

      {/* 检测进度 */}
      {detecting && (
        <Alert
          message={
            <div>
              <div style={{ marginBottom: 8 }}>
                <SyncOutlined spin /> {progress.message}
              </div>
              <Progress
                percent={progress.total > 0 ? Math.round((progress.current / progress.total) * 100) : 0}
                status="active"
                format={() => `${progress.current}/${progress.total}`}
              />
              <div style={{ marginTop: 8, fontSize: '12px', color: '#666' }}>
                已发现 {progress.found_duplicates} 组重复POC
              </div>
            </div>
          }
          type="info"
          style={{ marginBottom: 16, flexShrink: 0 }}
        />
      )}

      {/* 检测结果 */}
      {duplicates.length === 0 && !detecting ? (
        <Alert
          message="暂无重复检测结果"
          description="点击「开始检测」按钮来检查POC库中的重复项"
          type="info"
          showIcon
        />
      ) : (
        <div style={{ flex: 1, overflow: 'hidden', display: 'flex', flexDirection: 'column' }}>
          <Table
            columns={columns}
            dataSource={duplicates}
            rowKey="id"
            loading={detecting}
            className="yokan-flex-table"
            tableLayout="fixed"
            pagination={{
              defaultPageSize: 10,
              showSizeChanger: true,
              showQuickJumper: true,
              showTotal: (total) => `共 ${total} 组重复POC`,
            }}
          />
        </div>
      )}

      {/* 重复组详情模态框 */}
      <Modal
        title={`重复POC详情 - ${selectedGroup?.name}`}
        open={detailModalVisible}
        onCancel={() => setDetailModalVisible(false)}
        width={1000}
        footer={[
          <Button key="close" onClick={() => setDetailModalVisible(false)}>
            关闭
          </Button>,
          selectedGroup && (
            <Button 
              key="delete" 
              type="primary" 
              danger
              icon={<DeleteOutlined />}
              onClick={() => {
                deleteDuplicateGroup(selectedGroup);
                setDetailModalVisible(false);
              }}
            >
              删除重复项
            </Button>
          ),
        ]}
      >
        {selectedGroup && (
          <div>
            <Descriptions bordered size="small" column={2}>
              <Descriptions.Item label="POC名称" span={2}>
                {selectedGroup.name}
              </Descriptions.Item>
              <Descriptions.Item label="模板ID">
                {selectedGroup.template_id}
              </Descriptions.Item>
              <Descriptions.Item label="严重性">
                <Tag color={getSeverityColor(selectedGroup.severity)}>
                  {selectedGroup.severity.toUpperCase()}
                </Tag>
              </Descriptions.Item>
              <Descriptions.Item label="重复数量">
                <Badge count={selectedGroup.duplicate_count} style={{ backgroundColor: '#f50' }} />
              </Descriptions.Item>
              <Descriptions.Item label="相似度">
                <Progress 
                  percent={Math.round(selectedGroup.similarity_score * 100)} 
                  size="small"
                  format={(percent) => `${percent}%`}
                />
              </Descriptions.Item>
              <Descriptions.Item label="重复原因" span={2}>
                <Space wrap>
                  {selectedGroup.duplicate_reasons?.map(reason => (
                    <Tag key={reason} color="orange">{reason}</Tag>
                  ))}
                </Space>
              </Descriptions.Item>
            </Descriptions>

            <div style={{ marginTop: 16 }}>
              <Title level={5}>重复的POC列表:</Title>
              <Table
                columns={pocDetailColumns}
                dataSource={selectedGroup.poc_details}
                rowKey="id"
                pagination={false}
                size="small"
              />
              <Alert
                message="处理说明"
                description="系统将保留第一个POC（标记为绿色），删除其余重复的POC（标记为红色）。"
                type="info"
                showIcon
                style={{ marginTop: 16 }}
              />
            </div>
          </div>
        )}
      </Modal>
    </Card>
  );
};

export default POCDuplicateDetector;
