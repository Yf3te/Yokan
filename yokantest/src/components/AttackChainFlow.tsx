'use client';

import React, { useState, useCallback, useRef, useMemo } from 'react';
import { Card, Button, Space, Tag, Tooltip, Popover, Typography, Progress } from 'antd';
import { 
  PlusOutlined, 
  SettingOutlined, 
  DeleteOutlined, 
  PlayCircleOutlined,
  PauseCircleOutlined,
  CheckCircleOutlined,
  ClockCircleOutlined,
  ExclamationCircleOutlined,
  MergeOutlined
} from '@ant-design/icons';

const { Text } = Typography;

// 定义节点类型
type NodeType = 'processor' | 'aggregator' | 'scanner' | 'collector';

interface FlowNode {
  id: string;
  name: string;
  type: string;
  description: string;
  icon: string;
  color: string;
  position: { x: number; y: number };
  nodeType: NodeType;
  status: 'idle' | 'running' | 'completed' | 'error' | 'paused';
  progress: number;
  toolCount: number;
  dataCount: number;
  enabled: boolean;
  children: string[];
}

interface FlowConnection {
  id: string;
  sourceId: string;
  targetId: string;
  sourcePoint: { x: number; y: number };
  targetPoint: { x: number; y: number };
  animated: boolean;
}

interface AttackChainFlowProps {
  nodes: FlowNode[];
  onNodeClick?: (node: FlowNode) => void;
  onNodeAdd?: (parentId: string) => void;
  onNodeDelete?: (nodeId: string) => void;
  onNodeMove?: (nodeId: string, position: { x: number; y: number }) => void;
  onNodeMerge?: (nodeId: string) => void;
  readonly?: boolean;
}

const NodeTypeConfig: Record<NodeType, { icon: string; color: string; name: string }> = {
  processor: { icon: '🔄', color: '#1890ff', name: '处理器' },
  aggregator: { icon: '📊', color: '#1890ff', name: '聚合器' },
  scanner: { icon: '🔍', color: '#fa8c16', name: '扫描器' },
  collector: { icon: '📥', color: '#722ed1', name: '收集器' }
};

const StatusConfig = {
  idle: { color: '#d9d9d9', icon: <ClockCircleOutlined />, text: '待执行' },
  running: { color: '#1890ff', icon: <PlayCircleOutlined />, text: '运行中' },
  completed: { color: '#1890ff', icon: <CheckCircleOutlined />, text: '已完成' },
  error: { color: '#f5222d', icon: <ExclamationCircleOutlined />, text: '错误' },
  paused: { color: '#fa8c16', icon: <PauseCircleOutlined />, text: '已暂停' }
};

export default function AttackChainFlow({ 
  nodes, 
  onNodeClick, 
  onNodeAdd, 
  onNodeDelete, 
  onNodeMove, 
  onNodeMerge,
  readonly = false 
}: AttackChainFlowProps) {
  const [dragging, setDragging] = useState<{ nodeId: string; offset: { x: number; y: number } } | null>(null);
  const [selectedNode, setSelectedNode] = useState<string | null>(null);
  const containerRef = useRef<HTMLDivElement>(null);

  // 计算连接线 - 优化版（添加严格验证）
  const connections: FlowConnection[] = useMemo(() => {
    const conns: FlowConnection[] = [];
    const nodeIds = new Set(nodes.map(n => n.id)); // 创建有效节点ID集合
    
    nodes.forEach(node => {
      // 过滤掉无效的子节点ID
      const validChildren = node.children.filter(childId => nodeIds.has(childId));
      
      validChildren.forEach(childId => {
        const childNode = nodes.find(n => n.id === childId);
        if (!childNode) return; // 双重验证
        
        // 使用更精确的连接点计算
        const nodeWidth = 280;
        const nodeHeight = 120;
        
        const sourceCenterX = node.position.x + nodeWidth / 2;
        const sourceCenterY = node.position.y + nodeHeight / 2;
        const targetCenterX = childNode.position.x + nodeWidth / 2;
        const targetCenterY = childNode.position.y + nodeHeight / 2;
        
        const dx = targetCenterX - sourceCenterX;
        const dy = targetCenterY - sourceCenterY;
        const distance = Math.sqrt(dx * dx + dy * dy);
        
        // 只有当距离大于最小阈值时才创建连接（避免自连接或重叠节点）
        if (distance > 50) {
          const unitX = dx / distance;
          const unitY = dy / distance;
          
          conns.push({
            id: `${node.id}-${childId}`,
            sourceId: node.id,
            targetId: childId,
            sourcePoint: {
              x: sourceCenterX + unitX * (nodeWidth / 2),
              y: sourceCenterY + unitY * (nodeHeight / 2)
            },
            targetPoint: {
              x: targetCenterX - unitX * (nodeWidth / 2),
              y: targetCenterY - unitY * (nodeHeight / 2)
            },
            animated: node.status === 'running' || childNode.status === 'running'
          });
        }
      });
    });
    
    return conns;
  }, [nodes]);

  // 处理鼠标拖拽
  const handleMouseDown = useCallback((e: React.MouseEvent, nodeId: string) => {
    if (readonly) return;
    
    e.preventDefault();
    const rect = e.currentTarget.getBoundingClientRect();
    const containerRect = containerRef.current?.getBoundingClientRect();
    if (!containerRect) return;

    setDragging({
      nodeId,
      offset: {
        x: e.clientX - rect.left,
        y: e.clientY - rect.top
      }
    });
    setSelectedNode(nodeId);
  }, [readonly]);

  const handleMouseMove = useCallback((e: React.MouseEvent) => {
    if (!dragging || readonly) return;

    const containerRect = containerRef.current?.getBoundingClientRect();
    if (!containerRect) return;

    const newPosition = {
      x: e.clientX - containerRect.left - dragging.offset.x,
      y: e.clientY - containerRect.top - dragging.offset.y
    };

    onNodeMove?.(dragging.nodeId, newPosition);
  }, [dragging, readonly, onNodeMove]);

  const handleMouseUp = useCallback(() => {
    setDragging(null);
  }, []);

  // 渲染连接线
  const renderConnections = () => {
    return (
      <svg
        style={{
          position: 'absolute',
          top: 0,
          left: 0,
          width: '100%',
          height: '100%',
          pointerEvents: 'none',
          zIndex: 1
        }}
      >
        <defs>
          <marker
            id="arrowhead"
            markerWidth="10"
            markerHeight="7"
            refX="9"
            refY="3.5"
            orient="auto"
          >
            <polygon
              points="0 0, 10 3.5, 0 7"
              fill="#666"
            />
          </marker>
          <marker
            id="arrowhead-animated"
            markerWidth="10"
            markerHeight="7"
            refX="9"
            refY="3.5"
            orient="auto"
          >
            <polygon
              points="0 0, 10 3.5, 0 7"
              fill="#1890ff"
            />
          </marker>
        </defs>
        {connections.map(conn => {
          // 优化路径生成算法
          const dx = conn.targetPoint.x - conn.sourcePoint.x;
          const dy = conn.targetPoint.y - conn.sourcePoint.y;
          const distance = Math.sqrt(dx * dx + dy * dy);
          
          let pathD;
          if (distance < 80) {
            // 距离很近时使用直线
            pathD = `M ${conn.sourcePoint.x} ${conn.sourcePoint.y} L ${conn.targetPoint.x} ${conn.targetPoint.y}`;
          } else {
            // 使用自适应贝塞尔曲线
            const controlDistance = Math.min(distance * 0.3, 80);
            const angle = Math.atan2(dy, dx);
            
            const cp1x = conn.sourcePoint.x + Math.cos(angle) * controlDistance;
            const cp1y = conn.sourcePoint.y + Math.sin(angle) * controlDistance;
            const cp2x = conn.targetPoint.x - Math.cos(angle) * controlDistance;
            const cp2y = conn.targetPoint.y - Math.sin(angle) * controlDistance;
            
            pathD = `M ${conn.sourcePoint.x} ${conn.sourcePoint.y} C ${cp1x} ${cp1y}, ${cp2x} ${cp2y}, ${conn.targetPoint.x} ${conn.targetPoint.y}`;
          }
          
          return (
            <g key={conn.id}>
              <path
                d={pathD}
                stroke={conn.animated ? "#1890ff" : "#d9d9d9"}
                strokeWidth="2"
                fill="none"
                markerEnd={conn.animated ? "url(#arrowhead-animated)" : "url(#arrowhead)"}
                strokeDasharray={conn.animated ? "5,5" : "none"}
                style={conn.animated ? {
                  animation: "dash 1s linear infinite"
                } : {}}
              />
              {conn.animated && (
                <circle
                  r="3"
                  fill="#1890ff"
                >
                  <animateMotion
                    dur="2s"
                    repeatCount="indefinite"
                    path={pathD}
                  />
                </circle>
              )}
            </g>
          );
        })}
      </svg>
    );
  };

  // 渲染节点
  const renderNode = (node: FlowNode) => {
    const nodeType = NodeTypeConfig[node.nodeType];
    const status = StatusConfig[node.status];
    const isSelected = selectedNode === node.id;

    const nodeContent = (
      <Card
        size="small"
        style={{
          width: 280,
          borderColor: isSelected ? '#1890ff' : node.color,
          borderWidth: isSelected ? 3 : 2,
          opacity: node.enabled ? 1 : 0.6,
          cursor: readonly ? 'default' : 'move',
          boxShadow: isSelected ? '0 4px 12px rgba(24,144,255,0.3)' : '0 2px 8px rgba(0,0,0,0.1)',
          transform: isSelected ? 'scale(1.02)' : 'scale(1)',
          transition: 'all 0.2s ease'
        }}
        styles={{ body: { padding: 12 } }}
        onMouseDown={(e) => handleMouseDown(e, node.id)}
        onClick={() => onNodeClick?.(node)}
      >
        <div style={{ display: 'flex', alignItems: 'center', marginBottom: 8 }}>
          <span style={{ fontSize: 20, marginRight: 8 }}>{node.icon}</span>
          <div style={{ flex: 1 }}>
            <Text strong style={{ color: node.color, fontSize: 13 }}>
              {node.name}
            </Text>
            <br />
            <Text type="secondary" style={{ fontSize: 10 }}>
              工具{node.toolCount} 数据{node.dataCount}
            </Text>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center' }}>
            <Tag color={nodeType.color} style={{ fontSize: 9, marginBottom: 2 }}>
              {nodeType.name}
            </Tag>
            <Tag color={status.color} style={{ fontSize: 9 }}>
              {status.icon} {status.text}
            </Tag>
          </div>
        </div>

        {node.status === 'running' && (
          <Progress 
            percent={node.progress} 
            size="small" 
            style={{ marginBottom: 8 }}
            strokeColor="#1890ff"
          />
        )}

        <div style={{ marginBottom: 8 }}>
          <Text type="secondary" style={{ fontSize: 10 }}>
            {node.description}
          </Text>
        </div>

        {!readonly && (
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <Space size="small">
              <Tooltip title="添加子模块">
                <Button
                  type="text"
                  size="small"
                  icon={<PlusOutlined />}
                  onClick={(e) => {
                    e.stopPropagation();
                    onNodeAdd?.(node.id);
                  }}
                />
              </Tooltip>
              <Tooltip title="配置模块">
                <Button
                  type="text"
                  size="small"
                  icon={<SettingOutlined />}
                  onClick={(e) => {
                    e.stopPropagation();
                    onNodeClick?.(node);
                  }}
                />
              </Tooltip>
              <Tooltip title="合并模块">
                <Button
                  type="text"
                  size="small"
                  icon={<MergeOutlined />}
                  onClick={(e) => {
                    e.stopPropagation();
                    onNodeMerge?.(node.id);
                  }}
                />
              </Tooltip>
              <Tooltip title="删除模块">
                <Button
                  type="text"
                  size="small"
                  danger
                  icon={<DeleteOutlined />}
                  onClick={(e) => {
                    e.stopPropagation();
                    onNodeDelete?.(node.id);
                  }}
                />
              </Tooltip>
            </Space>
            <Text style={{ fontSize: 10, color: '#999' }}>
              {node.children.length} 子节点
            </Text>
          </div>
        )}
      </Card>
    );

    return (
      <div
        key={node.id}
        style={{
          position: 'absolute',
          left: node.position.x,
          top: node.position.y,
          zIndex: isSelected ? 10 : 2
        }}
      >
        {nodeContent}
      </div>
    );
  };

  return (
    <div
      ref={containerRef}
      style={{
        position: 'relative',
        width: '100%',
        height: '600px',
        overflow: 'auto',
        background: '#fafafa',
        border: '1px solid #d9d9d9',
        borderRadius: '6px'
      }}
      onMouseMove={handleMouseMove}
      onMouseUp={handleMouseUp}
      onMouseLeave={handleMouseUp}
    >
      <style jsx>{`
        @keyframes dash {
          to {
            stroke-dashoffset: -10;
          }
        }
      `}</style>
      
      {renderConnections()}
      {nodes.map(renderNode)}
      
      {nodes.length === 0 && (
        <div
          style={{
            position: 'absolute',
            top: '50%',
            left: '50%',
            transform: 'translate(-50%, -50%)',
            textAlign: 'center',
            color: '#999'
          }}
        >
          <Text type="secondary">暂无模块，点击"添加模块"开始构建攻击链</Text>
        </div>
      )}
    </div>
  );
}
