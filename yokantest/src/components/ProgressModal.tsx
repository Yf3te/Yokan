'use client';

import React, { useState, useEffect, useRef } from 'react';
import { Modal, Progress, Divider, Typography, Tag, Space, Button } from 'antd';
import { CheckCircleOutlined, ExclamationCircleOutlined, MinusOutlined } from '@ant-design/icons';
import { progressManager } from '../utils/progressManager';

const { Text, Title } = Typography;

interface ProgressModalProps {
  visible: boolean;
  taskId: string;
  title: string;
  url: string;
  onComplete: (data: any) => void;
  onError: (error: string) => void;
  onCancel: () => void;
  onMinimize: () => void;
}

export default function ProgressModal({ visible, taskId, title, url, onComplete, onError, onCancel, onMinimize }: ProgressModalProps) {
  const [progress, setProgress] = useState(0);
  const [stage, setStage] = useState('');
  const [message, setMessage] = useState('');
  const [logs, setLogs] = useState<any[]>([]);
  const [isCompleted, setIsCompleted] = useState(false);
  const [isError, setIsError] = useState(false);
  const [duplicates, setDuplicates] = useState<any[]>([]);
  const [task, setTask] = useState<any>(null);

  useEffect(() => {
    if (!visible || !taskId) {
      return;
    }

    // 获取或创建任务
    let currentTask = progressManager.getTask(taskId);
    if (!currentTask) {
      currentTask = progressManager.startTask(taskId, title, url);
    }

    setTask(currentTask);
    
    // 立即同步当前状态
    syncTaskState(currentTask);

    // 添加监听器
    const listener = (updatedTask: any) => {
      console.log('📡 任务状态更新:', updatedTask);
      syncTaskState(updatedTask);
      
      // 处理完成和错误状态
      if (updatedTask.status === 'completed' && updatedTask.data) {
        onComplete(updatedTask.data);
      } else if (updatedTask.status === 'error') {
        onError(updatedTask.message);
      }
    };

    progressManager.addListener(taskId, listener);

    return () => {
      progressManager.removeListener(taskId, listener);
    };
  }, [visible, taskId, title, url, onComplete, onError]);

  // 同步任务状态到组件状态
  const syncTaskState = (taskData: any) => {
    setProgress(taskData.progress || 0);
    setStage(taskData.stage || '');
    setMessage(taskData.message || '');
    setLogs(taskData.logs || []);
    setDuplicates(taskData.duplicates || []);
    setIsCompleted(taskData.status === 'completed');
    setIsError(taskData.status === 'error');
  };

  const getStageText = (stage: string) => {
    switch (stage) {
      case 'loading': return '加载数据';
      case 'detecting': return '检测重复';
      case 'merging': return '智能合并';
      case 'importing': return '导入规则';
      case 'completed': return '完成';
      case 'error': return '错误';
      default: return '处理中';
    }
  };

  const getProgressStatus = () => {
    if (isError) return 'exception';
    if (isCompleted) return 'success';
    return 'active';
  };

  return (
    <Modal
      title={
        <Space>
          {title}
          {isCompleted && <CheckCircleOutlined style={{ color: 'var(--primary)' }} />}
          {isError && <ExclamationCircleOutlined style={{ color: '#ff4d4f' }} />}
        </Space>
      }
      open={visible}
      onCancel={onCancel}
      footer={[
        <Button key="minimize" 
          icon={<MinusOutlined />} 
          onClick={onMinimize}
          disabled={isCompleted || isError}
          style={{ float: 'left' }}
        >
          后台运行
        </Button>,
        <Button key="cancel" onClick={onCancel} disabled={!isCompleted && !isError}>
          {isCompleted || isError ? '关闭' : '取消'}
        </Button>
      ]}
      width={600}
      maskClosable={false}
      style={{
        backgroundColor: '#1f1f1f',
        color: '#ffffff'
      }}
      styles={{
        header: { backgroundColor: '#1f1f1f', borderBottom: '1px solid #303030', color: '#ffffff' },
        body: { backgroundColor: '#1f1f1f', color: '#ffffff' },
        footer: { backgroundColor: '#1f1f1f', borderTop: '1px solid #303030' }
      }}
    >
      <div style={{ padding: '20px 0', backgroundColor: '#1f1f1f', color: '#ffffff' }}>
        {/* 主进度条 */}
        <div style={{ marginBottom: '24px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '8px' }}>
            <Text strong style={{ color: '#ffffff' }}>{getStageText(stage)}</Text>
            <Text type="secondary" style={{ color: '#8c8c8c' }}>{progress.toFixed(1)}%</Text>
          </div>
          <Progress 
            percent={progress} 
            status={getProgressStatus()}
            strokeColor={{
              '0%': '#108ee9',
              '100%': '#87d068',
            }}
            trailColor="#303030"
          />
        </div>

        {/* 当前状态 */}
        <div style={{ marginBottom: '16px' }}>
          <Text style={{ color: '#ffffff' }}>{message}</Text>
        </div>

        {/* 发现的重复项 */}
        {duplicates.length > 0 && (
          <div style={{ marginBottom: '16px' }}>
            <Title level={5} style={{ color: '#ffffff' }}>已发现重复项 ({duplicates.length})</Title>
            <div style={{ 
              maxHeight: '200px', 
              overflowY: 'auto', 
              border: '1px solid #303030', 
              borderRadius: '4px', 
              padding: '8px',
              backgroundColor: '#262626'
            }}>
              {duplicates.map((dup, index) => (
                <div key={index} style={{ 
                  marginBottom: '8px', 
                  padding: '8px', 
                  backgroundColor: '#1f1f1f', 
                  borderRadius: '4px',
                  border: '1px solid #303030'
                }}>
                  <Space>
                    <Tag color={dup.conflict_type === 'exact' ? 'red' : 'orange'}>
                      {dup.conflict_type === 'exact' ? '完全重复' : '相似'}
                    </Tag>
                    <Text strong style={{ color: '#ffffff' }}>{dup.rule1_name}</Text>
                    <Text type="secondary" style={{ color: '#8c8c8c' }}>↔</Text>
                    <Text strong style={{ color: '#ffffff' }}>{dup.rule2_name}</Text>
                    <Text type="secondary" style={{ color: '#8c8c8c' }}>({(dup.similarity * 100).toFixed(1)}%)</Text>
                  </Space>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* 详细日志 */}
        <Divider orientation="left" style={{ borderColor: '#303030', color: '#ffffff' }}>详细日志</Divider>
        <div style={{ 
          maxHeight: '150px', 
          overflowY: 'auto', 
          backgroundColor: '#262626', 
          padding: '8px', 
          borderRadius: '4px',
          border: '1px solid #303030'
        }}>
          {logs.map((log, index) => (
            <div key={index} style={{ fontSize: '12px', marginBottom: '4px' }}>
              <Text type="secondary" style={{ color: '#8c8c8c' }}>
                {new Date(log.timestamp * 1000).toLocaleTimeString()}
              </Text>
              <Text style={{ marginLeft: '8px', color: '#ffffff' }}>{log.message}</Text>
            </div>
          ))}
        </div>
      </div>
    </Modal>
  );
}
