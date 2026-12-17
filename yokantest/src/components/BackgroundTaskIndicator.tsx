'use client';

import React, { useState, useEffect } from 'react';
import { Badge, Button, Dropdown, Progress, Typography, Space, Card } from 'antd';
import { BellOutlined, EyeOutlined } from '@ant-design/icons';
import { progressManager } from '../utils/progressManager';

const { Text } = Typography;

interface BackgroundTaskIndicatorProps {
  onViewTask: (taskId: string) => void;
}

export default function BackgroundTaskIndicator({ onViewTask }: BackgroundTaskIndicatorProps) {
  const [runningTasks, setRunningTasks] = useState<any[]>([]);

  useEffect(() => {
    // 定期检查运行中的任务
    const checkTasks = () => {
      const tasks = progressManager.getRunningTasks();
      setRunningTasks(tasks);
    };

    checkTasks(); // 立即检查一次
    const interval = setInterval(checkTasks, 1000); // 每秒检查一次

    return () => clearInterval(interval);
  }, []);

  if (runningTasks.length === 0) {
    return null;
  }

  const getStageText = (stage: string) => {
    switch (stage) {
      case 'loading': return '加载数据';
      case 'detecting': return '检测重复';
      case 'merging': return '智能合并';
      case 'importing': return '导入规则';
      default: return '处理中';
    }
  };

  const menuItems = runningTasks.map(task => ({
    key: task.id,
    label: (
      <Card 
        size="small" 
        style={{ 
          width: 300, 
          margin: 0,
          backgroundColor: '#1f1f1f',
          border: '1px solid #303030'
        }}
        styles={{ body: { padding: '12px' } }}
      >
        <div style={{ marginBottom: '8px' }}>
          <Text strong style={{ color: '#ffffff' }}>{task.title}</Text>
        </div>
        <div style={{ marginBottom: '8px' }}>
          <Text style={{ fontSize: '12px', color: '#8c8c8c' }}>
            {getStageText(task.stage)} - {task.progress.toFixed(1)}%
          </Text>
        </div>
        <Progress 
          percent={task.progress} 
          size="small" 
          strokeColor={{ '0%': '#108ee9', '100%': '#87d068' }}
          trailColor="#303030"
          showInfo={false}
        />
        <div style={{ marginTop: '8px', textAlign: 'right' }}>
          <Button 
            size="small" 
            type="primary" 
            icon={<EyeOutlined />}
            onClick={(e) => {
              e.stopPropagation();
              onViewTask(task.id);
            }}
          >
            查看详情
          </Button>
        </div>
      </Card>
    ),
  }));

  return (
    <div style={{ 
      position: 'fixed', 
      top: '20px', 
      right: '20px', 
      zIndex: 1000 
    }}>
      <Dropdown
        menu={{ items: menuItems }}
        placement="bottomRight"
        trigger={['click']}
        popupRender={(menu) => (
          <div style={{ 
            backgroundColor: '#1f1f1f', 
            border: '1px solid #303030',
            borderRadius: '6px',
            padding: '8px'
          }}>
            <div style={{ 
              padding: '8px 12px', 
              borderBottom: '1px solid #303030',
              marginBottom: '8px'
            }}>
              <Text strong style={{ color: '#ffffff' }}>
                后台任务 ({runningTasks.length})
              </Text>
            </div>
            {menu}
          </div>
        )}
      >
        <Badge count={runningTasks.length} offset={[-5, 5]}>
          <Button 
            type="primary" 
            shape="circle" 
            icon={<BellOutlined />}
            size="large"
            style={{
              backgroundColor: '#722ed1',
              borderColor: '#722ed1'
            }}
          />
        </Badge>
      </Dropdown>
    </div>
  );
}


