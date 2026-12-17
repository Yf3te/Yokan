import React, { useState, useRef, useCallback, useEffect } from 'react';
import { getApiBaseUrl } from '@/utils/apiConfig';
import { App, Button, Modal, Input, Typography, Select, Switch, Tooltip } from 'antd';
import { 
  DeleteOutlined, 
  SettingOutlined,
  LinkOutlined,
  PlayCircleOutlined,
  QuestionCircleOutlined
} from '@ant-design/icons';

const { Text } = Typography;

// 工具节点接口
export interface ToolNode {
  id: string;
  name: string;
  toolType: string;
  execution_type?: string; // 🔥 统一使用下划线命名，与后端一致
  description?: string;
  icon?: string;
  color?: string;
  position: { x: number; y: number };
  children: string[];
  parentId?: string;
  status: 'idle' | 'running' | 'completed' | 'error' | 'paused';
  progress: number;
  enabled: boolean;
  config?: Record<string, any>;
  inputData?: any[];
  outputData?: any[];
}

// 连接线接口
export interface FlowConnection {
  id: string;
  sourceId: string;
  targetId: string;
  sourcePoint: { x: number; y: number };
  targetPoint: { x: number; y: number };
}

// 可用工具接口
export interface AvailableTool {
  id: string;
  name: string;
  module: string;
  icon?: string;
  color?: string;
  execution_type?: string; // 工具执行类型：internal_api 或 external_command
}

// 组件Props
export interface ToolChainFlowProps {
  nodes: ToolNode[];
  availableTools: AvailableTool[];
  onNodeAdd: (tool: ToolNode) => void;
  onNodeDelete: (nodeId: string) => void;
  onNodeMove: (nodeId: string, position: { x: number; y: number }) => void;
  onNodeUpdate: (nodeId: string, updates: Partial<ToolNode>) => void;
  onExecute: (nodes: ToolNode[]) => void;
  onNodeClick?: (node: ToolNode) => void;
}

const ToolChainFlow: React.FC<ToolChainFlowProps> = ({
  nodes,
  availableTools,
  onNodeAdd,
  onNodeDelete,
  onNodeMove,
  onNodeUpdate,
  onExecute,
  onNodeClick
}) => {
  const { message } = App.useApp();

  // 监控节点变化
  useEffect(() => {
    console.log('🎯 ToolChainFlow 接收到新的节点数据:', nodes.length, '个节点');
    console.log('🎯 节点列表:', nodes.map(n => `${n.name}(${n.id})`));
  }, [nodes]);

  const [configModalVisible, setConfigModalVisible] = useState(false);
  const [currentNode, setCurrentNode] = useState<ToolNode | null>(null);
  const [connectMode, setConnectMode] = useState(false);
  const [selectedSourceNode, setSelectedSourceNode] = useState<string | null>(null);
  const [draggedNode, setDraggedNode] = useState<string | null>(null);
  const [dragOffset, setDragOffset] = useState({ x: 0, y: 0 });
  const [selectedCategory, setSelectedCategory] = useState<string>('全部');
  
  const containerRef = useRef<HTMLDivElement>(null);

  // 获取节点连接点 - 箭头尖端正好接触卡片边框
  const getConnectionPoint = (
    sourcePos: { x: number; y: number },
    targetPos: { x: number; y: number },
    isSource: boolean
  ) => {
    const nodeWidth = 100;
    const nodeHeight = 60;
    
    const sourceCenterX = sourcePos.x + nodeWidth / 2;
    const sourceCenterY = sourcePos.y + nodeHeight / 2;
    const targetCenterX = targetPos.x + nodeWidth / 2;
    const targetCenterY = targetPos.y + nodeHeight / 2;
    
    const dx = targetCenterX - sourceCenterX;
    const dy = targetCenterY - sourceCenterY;
    const distance = Math.sqrt(dx * dx + dy * dy);
    
    if (distance === 0) return { x: sourceCenterX, y: sourceCenterY };
    
    // 计算单位向量
    const unitX = dx / distance;
    const unitY = dy / distance;
    
    // 精确的矩形边界计算
    const getEdgePoint = (centerX: number, centerY: number, dirX: number, dirY: number) => {
      const halfWidth = nodeWidth / 2;
      const halfHeight = nodeHeight / 2;
      
      // 计算方向的绝对值
      const absDirX = Math.abs(dirX);
      const absDirY = Math.abs(dirY);
      
      // 确定与哪个边相交
      let intersectX, intersectY;
      
      if (absDirX * halfHeight > absDirY * halfWidth) {
        // 与左右边相交
        intersectX = centerX + (dirX > 0 ? halfWidth : -halfWidth);
        intersectY = centerY + (dirY * halfWidth) / absDirX;
      } else {
        // 与上下边相交
        intersectX = centerX + (dirX * halfHeight) / absDirY;
        intersectY = centerY + (dirY > 0 ? halfHeight : -halfHeight);
      }
      
      return { x: intersectX, y: intersectY };
    };
    
    if (isSource) {
      // 源节点：从节点边缘开始
      return getEdgePoint(sourceCenterX, sourceCenterY, unitX, unitY);
    } else {
      // 目标节点：箭头尖端正好接触卡片边框
      return getEdgePoint(targetCenterX, targetCenterY, -unitX, -unitY);
    }
  };

  // 生成连接线
  const generateConnections = (): FlowConnection[] => {
    const connections: FlowConnection[] = [];
    
    nodes.forEach(node => {
      node.children.forEach(childId => {
        const childNode = nodes.find(n => n.id === childId);
        if (childNode) {
          const connectionId = `${node.id}-${childId}`;
          const sourcePoint = getConnectionPoint(node.position, childNode.position, true);
          const targetPoint = getConnectionPoint(node.position, childNode.position, false);
          
          connections.push({
            id: connectionId,
            sourceId: node.id,
            targetId: childId,
            sourcePoint,
            targetPoint
          });
        }
      });
    });
    
    return connections;
  };

  const connections = generateConnections();

  // 🔥 优化的流畅SVG路径生成 - 平滑的S形曲线
  const generatePath = (connection: FlowConnection) => {
    const { sourcePoint, targetPoint } = connection;
    const dx = targetPoint.x - sourcePoint.x;
    const dy = targetPoint.y - sourcePoint.y;
    const distance = Math.sqrt(dx * dx + dy * dy);
    
    // 非常短的距离使用直线
    if (distance < 30) {
      return `M ${sourcePoint.x} ${sourcePoint.y} L ${targetPoint.x} ${targetPoint.y}`;
    }
    
    const absDx = Math.abs(dx);
    const absDy = Math.abs(dy);
    
    // 判断主要方向
    const isMainlyHorizontal = absDx > absDy * 1.5;
    const isMainlyVertical = absDy > absDx * 1.5;
    const isDownward = dy > 0;
    const isRightward = dx > 0;
    
    // 🌟 动态曲线强度 - 根据距离自适应
    const curveStrength = Math.min(Math.max(distance * 0.35, 25), 80);
    
    let cp1x, cp1y, cp2x, cp2y;
    
    if (isMainlyHorizontal) {
      // 主要水平方向 - 水平S形曲线
      cp1x = sourcePoint.x + (isRightward ? curveStrength : -curveStrength);
      cp1y = sourcePoint.y;
      cp2x = targetPoint.x - (isRightward ? curveStrength : -curveStrength);
      cp2y = targetPoint.y;
    } else if (isMainlyVertical) {
      // 主要垂直方向 - 垂直S形曲线
      cp1x = sourcePoint.x;
      cp1y = sourcePoint.y + (isDownward ? curveStrength : -curveStrength);
      cp2x = targetPoint.x;
      cp2y = targetPoint.y - (isDownward ? curveStrength : -curveStrength);
    } else {
      // 斜向连接 - 使用平滑的对角曲线
      // 控制点沿着连接方向的垂直方向偏移，形成自然的弧线
      const midX = (sourcePoint.x + targetPoint.x) / 2;
      const midY = (sourcePoint.y + targetPoint.y) / 2;
      
      // 计算垂直于连接线的偏移方向
      const perpX = -dy / distance;
      const perpY = dx / distance;
      
      // 根据连接方向决定弧线弯曲方向
      const bendDirection = (isRightward === isDownward) ? 1 : -1;
      const bendAmount = curveStrength * 0.3 * bendDirection;
      
      // 第一个控制点：从源点出发，沿主方向
      cp1x = sourcePoint.x + dx * 0.25 + perpX * bendAmount;
      cp1y = sourcePoint.y + dy * 0.25 + perpY * bendAmount;
      
      // 第二个控制点：接近目标点，沿主方向
      cp2x = targetPoint.x - dx * 0.25 + perpX * bendAmount;
      cp2y = targetPoint.y - dy * 0.25 + perpY * bendAmount;
    }
    
    // 使用三次贝塞尔曲线
    return `M ${sourcePoint.x} ${sourcePoint.y} C ${cp1x} ${cp1y}, ${cp2x} ${cp2y}, ${targetPoint.x} ${targetPoint.y}`;
  };

  // 处理鼠标拖拽
  const handleMouseDown = (e: React.MouseEvent, nodeId: string) => {
    if (connectMode) {
      handleConnectModeClick(nodeId);
      return;
    }

    const node = nodes.find(n => n.id === nodeId);
    if (!node) return;

    const rect = containerRef.current?.getBoundingClientRect();
    if (!rect) return;

    setDraggedNode(nodeId);
    setDragOffset({
      x: e.clientX - rect.left - node.position.x,
      y: e.clientY - rect.top - node.position.y
    });
  };

  const handleMouseMove = useCallback((e: MouseEvent) => {
    if (!draggedNode || !containerRef.current) return;

    const rect = containerRef.current.getBoundingClientRect();
    const newPosition = {
      x: Math.max(0, Math.min(800, e.clientX - rect.left - dragOffset.x)),
      y: Math.max(0, Math.min(600, e.clientY - rect.top - dragOffset.y))
    };

    onNodeMove(draggedNode, newPosition);
  }, [draggedNode, dragOffset, onNodeMove]);

  const handleMouseUp = useCallback(() => {
    setDraggedNode(null);
  }, []);

  useEffect(() => {
    if (draggedNode) {
      document.addEventListener('mousemove', handleMouseMove);
      document.addEventListener('mouseup', handleMouseUp);
      return () => {
        document.removeEventListener('mousemove', handleMouseMove);
        document.removeEventListener('mouseup', handleMouseUp);
      };
    }
  }, [draggedNode, handleMouseMove, handleMouseUp]);

  // 连接模式处理
  const handleConnectModeClick = (nodeId: string) => {
    if (!selectedSourceNode) {
      setSelectedSourceNode(nodeId);
      message.info('已选择源节点，请选择目标节点');
    } else if (selectedSourceNode !== nodeId) {
      // 创建连接
      const sourceNode = nodes.find(n => n.id === selectedSourceNode);
      if (sourceNode && !sourceNode.children.includes(nodeId)) {
        const updatedChildren = [...sourceNode.children, nodeId];
        onNodeUpdate(selectedSourceNode, { children: updatedChildren });
        message.success('节点连接成功');
      }
      setSelectedSourceNode(null);
      setConnectMode(false);
    } else {
      setSelectedSourceNode(null);
      message.info('已取消选择');
    }
  };



  // 配置工具
  const handleConfigTool = (node: ToolNode) => {
    console.log('🔧 打开配置Modal，节点信息:', {
      name: node.name,
      execution_type: node.execution_type,
      config: node.config
    });
    setCurrentNode(node);
    setConfigModalVisible(true);
  };

  // 保存配置
  const handleSaveConfig = () => {
    if (!currentNode) return;
    
    onNodeUpdate(currentNode.id, currentNode);
    setConfigModalVisible(false);
    setCurrentNode(null);
    message.success('配置保存成功');
  };

  // 获取工具分类
  const categories = ['全部', ...Array.from(new Set(availableTools.map(tool => tool.module)))];
  
  // 🔍 调试：打印工具列表
  useEffect(() => {
    console.log('📦 ToolChainFlow 收到的 availableTools:', availableTools.length, '个工具');
    if (availableTools.length > 0) {
      const subfinder = availableTools.find(t => t.name === 'subfinder');
      if (subfinder) {
        console.log('🔍 subfinder 工具数据:', subfinder);
      }
    }
  }, [availableTools]);
  
  // 过滤工具
  const filteredTools = selectedCategory === '全部' 
    ? availableTools 
    : availableTools.filter(tool => tool.module === selectedCategory);

  return (
    <div className="tool-chain-container" style={{
      width: '100%',
      height: '600px',
      display: 'flex',
      borderRadius: '8px',
      overflow: 'hidden'
    }}>
      {/* 主工作区 */}
      <div 
        ref={containerRef}
        onDrop={async (e) => {
          e.preventDefault();
          const rect = containerRef.current?.getBoundingClientRect();
          if (!rect) return;
          
          try {
            const toolData = JSON.parse(e.dataTransfer.getData('application/json'));
            console.log('📦 拖放工具数据:', toolData);
            console.log('🔍 execution_type:', toolData.execution_type);
            console.log('🔍 完整的 toolData 对象:', JSON.stringify(toolData, null, 2));
            
            // 🔧 从工具管理获取默认配置
            let defaultConfig: Record<string, any> = {
              timeout: 2,
              ports: 'top1000' // 端口扫描默认模式
            };
            
            // 🔥 只有内部工具才添加 concurrency
            const isInternalTool = !toolData.execution_type || 
                                   toolData.execution_type === 'internal_api' || 
                                   toolData.execution_type === 'internal';
            
            if (isInternalTool) {
              defaultConfig.concurrency = 3;
            }
            
            try {
              // 🔥 使用 apiService 替代 fetch - 手动添加认证头
              console.log(`🔍 正在从工具管理读取配置: ID=${toolData.id}`);
              const token = localStorage.getItem('token');
              const response = await fetch(`${getApiBaseUrl()}/tools/${toolData.id}`, {
                headers: {
                  'Authorization': token ? `Bearer ${token}` : '',
                },
              });
              console.log(`📡 API响应状态: ${response.status}`);
              
              if (response.ok) {
                const tool = await response.json();
                console.log(`📦 API返回数据:`, tool);
                
                defaultConfig.timeout = tool.timeout || 60;
                
                // 🔥 只有内部工具才设置 concurrency
                if (isInternalTool) {
                  defaultConfig.concurrency = tool.concurrency || 3;
                }
                
                console.log(`✅ 从工具管理读取配置成功: ${tool.name}`, defaultConfig);
              } else {
                const errorText = await response.text();
                console.warn(`⚠️ API返回错误: ${response.status} - ${errorText}`);
              }
            } catch (apiError) {
              console.error('❌ 获取工具配置失败:', apiError);
            }
            
            const newNode: ToolNode = {
              id: `node-${Date.now()}`,
              name: toolData.name,
              toolType: toolData.module,
              execution_type: toolData.execution_type, // 🔥 统一使用下划线命名
              description: `${toolData.name} 工具`,
              icon: toolData.icon || '🔧',
              color: toolData.color || '#1890ff',
              position: { 
                x: Math.max(0, Math.min(600, e.clientX - rect.left - 50)), 
                y: Math.max(0, Math.min(500, e.clientY - rect.top - 30))
              },
              children: [],
              status: 'idle',
              progress: 0,
              enabled: true,
              config: defaultConfig // 使用从工具管理读取的配置
            };
            console.log('✅ 创建的新节点:', newNode);
            console.log('✅ 新节点的 execution_type:', newNode.execution_type);
            onNodeAdd(newNode);
            message.success(`已添加工具: ${toolData.name}（配置已同步）`);
          } catch (error) {
            console.error('拖放处理失败:', error);
          }
        }}
        onDragOver={(e) => {
          e.preventDefault();
          e.dataTransfer.dropEffect = 'copy';
        }}
        className="tool-chain-workspace"
        style={{
          flex: 1,
          height: '100%',
          position: 'relative',
          overflow: 'hidden'
        }}
      >
        {/* 工具栏 - 只保留执行按钮 */}


      {/* 🎨 优化的SVG连接线 - 更丝滑的动画效果 */}
      {connections.length > 0 && (
        <svg
          style={{
            position: 'absolute',
            top: 0,
            left: 0,
            width: '100%',
            height: '100%',
            pointerEvents: 'none',
            zIndex: 5
          }}
        >
          <defs>
            {/* 🎯 箭头标记 - 1.5倍大小，箭头尖端正好在线条终点（卡片边框） */}
            <marker
              id="arrowhead"
              markerWidth="12"
              markerHeight="9"
              refX="12"
              refY="4.5"
              orient="auto"
              markerUnits="userSpaceOnUse"
            >
              <path
                d="M0,0 L12,4.5 L0,9 L3,4.5 z"
                fill="#1890ff"
                opacity="1"
                stroke="none"
              />
            </marker>
            
            {/* 🎯 发光箭头 - 1.5倍大小 */}
            <marker
              id="arrowheadGlow"
              markerWidth="15"
              markerHeight="12"
              refX="15"
              refY="6"
              orient="auto"
              markerUnits="userSpaceOnUse"
            >
              <path
                d="M0,0 L15,6 L0,12 L3.75,6 z"
                fill="#73d13d"
                opacity="1"
                stroke="none"
                filter="url(#arrowGlow)"
              />
            </marker>

            {/* 🌈 增强的渐变效果 - 更丝滑的过渡 */}
            <linearGradient id="connectionGradient" x1="0%" y1="0%" x2="100%" y2="0%">
              <stop offset="0%" stopColor="#1890ff" stopOpacity="0.9"/>
              <stop offset="40%" stopColor="#36cfc9" stopOpacity="0.95"/>
              <stop offset="100%" stopColor="#1890ff" stopOpacity="1"/>
            </linearGradient>
            
            {/* 🎨 悬停时的渐变 - 更亮的颜色 */}
            <linearGradient id="connectionGradientHover" x1="0%" y1="0%" x2="100%" y2="0%">
              <stop offset="0%" stopColor="#40a9ff" stopOpacity="1"/>
              <stop offset="40%" stopColor="#5cdbd3" stopOpacity="1"/>
              <stop offset="100%" stopColor="#73d13d" stopOpacity="1"/>
            </linearGradient>
            
            {/* ✨ 线条发光滤镜 */}
            <filter id="glow" x="-50%" y="-50%" width="200%" height="200%">
              <feGaussianBlur stdDeviation="3" result="coloredBlur"/>
              <feMerge>
                <feMergeNode in="coloredBlur"/>
                <feMergeNode in="SourceGraphic"/>
              </feMerge>
            </filter>
            
            {/* ✨ 箭头发光滤镜 */}
            <filter id="arrowGlow" x="-100%" y="-100%" width="300%" height="300%">
              <feGaussianBlur stdDeviation="1.5" result="blur"/>
              <feMerge>
                <feMergeNode in="blur"/>
                <feMergeNode in="SourceGraphic"/>
              </feMerge>
            </filter>
            
            {/* 🌟 动画流动效果 */}
            <linearGradient id="flowGradient" x1="0%" y1="0%" x2="100%" y2="0%">
              <stop offset="0%" stopColor="#1890ff" stopOpacity="0.3">
                <animate attributeName="offset" values="0;1;0" dur="2s" repeatCount="indefinite"/>
              </stop>
              <stop offset="50%" stopColor="#1890ff" stopOpacity="0.8">
                <animate attributeName="offset" values="0.5;1.5;0.5" dur="2s" repeatCount="indefinite"/>
              </stop>
              <stop offset="100%" stopColor="#1890ff" stopOpacity="0.3">
                <animate attributeName="offset" values="1;2;1" dur="2s" repeatCount="indefinite"/>
              </stop>
            </linearGradient>
          </defs>
          {connections.map(connection => (
            <g key={connection.id}>
              {/* 🌟 底层发光效果 */}
              <path
                d={generatePath(connection)}
                stroke="rgba(24, 144, 255, 0.15)"
                strokeWidth="8"
                fill="none"
                strokeLinecap="round"
                strokeLinejoin="round"
                style={{ filter: 'blur(4px)' }}
              />
              {/* 🎨 主连接线 - 丝滑的视觉效果 */}
              <path
                d={generatePath(connection)}
                stroke="url(#connectionGradient)"
                strokeWidth="2.5"
                fill="none"
                markerEnd="url(#arrowhead)"
                strokeLinecap="round"
                strokeLinejoin="round"
                style={{
                  filter: 'drop-shadow(0 1px 3px rgba(82, 196, 26, 0.4))',
                  transition: 'all 0.25s cubic-bezier(0.4, 0, 0.2, 1)',
                  cursor: 'pointer'
                }}
                onMouseEnter={(e) => {
                  e.currentTarget.style.strokeWidth = '3.5';
                  e.currentTarget.style.stroke = 'url(#connectionGradientHover)';
                  e.currentTarget.style.filter = 'url(#glow) drop-shadow(0 2px 6px rgba(82, 196, 26, 0.5))';
                }}
                onMouseLeave={(e) => {
                  e.currentTarget.style.strokeWidth = '2.5';
                  e.currentTarget.style.stroke = 'url(#connectionGradient)';
                  e.currentTarget.style.filter = 'drop-shadow(0 2px 4px rgba(24, 144, 255, 0.25))';
                }}
              />
            </g>
          ))}
        </svg>
      )}

      {/* 工具节点 */}
      {nodes.map(node => (
        <div
          key={node.id}
          className="tool-chain-node"
          style={{
            position: 'absolute',
            left: node.position.x,
            top: node.position.y,
            width: '100px',
            height: '60px',
            border: `2px solid ${selectedSourceNode === node.id ? '#f78e3d' : 'var(--border)'}`,
            borderRadius: '8px',
            cursor: connectMode ? 'crosshair' : 'move',
            zIndex: 2,
            display: 'flex',
            flexDirection: 'column',
            alignItems: 'center',
            justifyContent: 'center',
            padding: '4px'
          }}
          onMouseDown={(e) => handleMouseDown(e, node.id)}
          onClick={() => onNodeClick?.(node)}
        >
          {/* 节点内容 */}
          <div style={{ 
            fontSize: '10px', 
            color: 'var(--text-primary)', 
            textAlign: 'center',
            overflow: 'hidden',
            textOverflow: 'ellipsis',
            whiteSpace: 'nowrap',
            width: '90px'
          }}>
            {node.icon} {node.name.length > 8 ? node.name.substring(0, 8) + '...' : node.name}
          </div>
          
          {/* 操作按钮 */}
          <div style={{
            position: 'absolute',
            top: '-8px',
            right: '-8px',
            display: 'flex',
            gap: '2px'
          }}>
            {/* 连接按钮 */}
            <button
              style={{
                width: '18px',
                height: '18px',
                borderRadius: '50%',
                border: selectedSourceNode === node.id ? '2px solid #fff' : 'none',
                background: selectedSourceNode === node.id ? '#1890ff' : '#17a2b8',
                color: 'white',
                fontSize: '10px',
                cursor: 'pointer',
                boxShadow: '0 2px 4px rgba(0,0,0,0.3)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                zIndex: 10,
                position: 'relative'
              }}
              onClick={(e) => {
                e.stopPropagation();
                if (selectedSourceNode === null) {
                  // 第一次点击：选择源节点
                  setSelectedSourceNode(node.id);
                  message.info(`已选择"${node.name}"作为源节点，请点击目标节点的连接按钮`);
                } else if (selectedSourceNode === node.id) {
                  // 点击同一个节点：取消选择
                  setSelectedSourceNode(null);
                  message.info('已取消连接');
                } else {
                  // 第二次点击：连接到目标节点
                  const sourceNode = nodes.find(n => n.id === selectedSourceNode);
                  if (sourceNode && !sourceNode.children.includes(node.id)) {
                    onNodeUpdate(selectedSourceNode, {
                      children: [...sourceNode.children, node.id]
                    });
                    message.success(`已连接: ${sourceNode.name} → ${node.name}`);
                  } else if (sourceNode?.children.includes(node.id)) {
                    message.warning('这两个节点已经连接');
                  }
                  setSelectedSourceNode(null);
                }
              }}
              onMouseDown={(e) => e.stopPropagation()}
              title={selectedSourceNode === node.id ? '点击取消' : selectedSourceNode ? '点击连接到此节点' : '点击开始连接'}
            >
              🔗
            </button>
            {/* 设置按钮 */}
            <button
              style={{
                width: '18px',
                height: '18px',
                borderRadius: '50%',
                border: 'none',
                background: '#007bff',
                color: 'white',
                fontSize: '8px',
                cursor: 'pointer',
                boxShadow: '0 2px 4px rgba(0,0,0,0.3)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                zIndex: 10,
                position: 'relative'
              }}
              onClick={(e) => {
                e.stopPropagation();
                console.log('🔵 配置按钮被点击:', node.id, node.name);
                handleConfigTool(node);
              }}
              onMouseDown={(e) => e.stopPropagation()}
            >
              ⚙️
            </button>
            {/* 删除按钮 */}
            <button
              style={{
                width: '18px',
                height: '18px',
                borderRadius: '50%',
                border: 'none',
                background: '#dc3545',
                color: 'white',
                fontSize: '10px',
                cursor: 'pointer',
                boxShadow: '0 2px 4px rgba(0,0,0,0.3)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                zIndex: 10,
                position: 'relative'
              }}
              onClick={(e) => {
                e.stopPropagation();
                console.log('🔴 删除按钮被点击:', node.id, node.name);
                try {
                onNodeDelete(node.id);
                  console.log('✅ 删除函数调用成功');
                } catch (error) {
                  console.error('❌ 删除函数调用失败:', error);
                }
              }}
              onMouseDown={(e) => e.stopPropagation()}
            >
              ×
            </button>
          </div>
        </div>
      ))}

      {/* 空状态 */}
      {nodes.length === 0 && (
        <div style={{
          position: 'absolute',
          top: '50%',
          left: '50%',
          transform: 'translate(-50%, -50%)',
          textAlign: 'center',
          color: 'var(--text-secondary)'
        }}>
          <Text type="secondary">暂无工具节点，请以“智能目标处理“为第一节点，不然无法确保攻击链成功执行</Text>
                     <div style={{ marginTop: '16px' }}>
             <Text type="secondary" style={{ fontSize: '12px' }}>
               可用工具：{availableTools.length > 0 ? availableTools.map(tool => tool.name).join(', ') : '正在加载...'}
             </Text>
           </div>
        </div>
      )}

      

      {/* 配置工具模态框 */}
      <Modal
        title={`配置工具 - ${currentNode?.name}`}
        open={configModalVisible}
        onOk={handleSaveConfig}
        onCancel={() => {
          setConfigModalVisible(false);
          setCurrentNode(null);
        }}
        width={600}
      >
        {currentNode && (() => {
          // Debug信息
          console.log('🎨 Modal渲染，execution_type:', currentNode.execution_type, '判断结果:', (!currentNode.execution_type || currentNode.execution_type === 'internal_api' || currentNode.execution_type === 'internal'));
          
          return (
          <div className="tool-chain-config-modal">
            <div style={{ marginBottom: '16px' }}>
              <label style={{ color: 'var(--text-primary)', marginBottom: '8px', display: 'block' }}>
                工具名称：
              </label>
              <Input
                value={currentNode.name}
                onChange={e => setCurrentNode({ ...currentNode, name: e.target.value })}
              />
            </div>
            
            <div style={{ marginBottom: '16px' }}>
              <label style={{ color: 'var(--text-primary)', marginBottom: '8px', display: 'block' }}>
                超时时间（秒）：
              </label>
              <Input
                style={{ width: '100%' }}
                value={currentNode.config?.timeout ?? 60}
                onChange={e => {
                  const val = e.target.value;
                  if (val === '') {
                    setCurrentNode({ ...currentNode, config: { ...currentNode.config, timeout: '' as any } });
                    return;
                  }
                  const num = parseInt(val);
                  if (!isNaN(num)) {
                    setCurrentNode({ ...currentNode, config: { ...currentNode.config, timeout: num } });
                  }
                }}
                onBlur={e => {
                  const val = parseInt(e.target.value);
                  if (isNaN(val) || val <= 0) {
                    setCurrentNode({ ...currentNode, config: { ...currentNode.config, timeout: 60 } });
                  }
                }}
              />
            </div>
            
            {/* 仅内部工具显示线程数和并发数 */}
            {(!currentNode.execution_type || currentNode.execution_type === 'internal_api' || currentNode.execution_type === 'internal') && (
              <div style={{ marginBottom: '16px' }}>
                <label style={{ color: 'var(--text-primary)', marginBottom: '8px', display: 'block' }}>
                  并发数：
                </label>
                <Input
                  style={{ width: '100%' }}
                  value={currentNode.config?.concurrency ?? 3}
                  onChange={e => {
                    const val = e.target.value;
                    if (val === '') {
                      setCurrentNode({ ...currentNode, config: { ...currentNode.config, concurrency: '' as any } });
                      return;
                    }
                    const num = parseInt(val);
                    if (!isNaN(num)) {
                      setCurrentNode({ ...currentNode, config: { ...currentNode.config, concurrency: num } });
                    }
                  }}
                  onBlur={e => {
                    const val = parseInt(e.target.value);
                    if (isNaN(val) || val <= 0) {
                      setCurrentNode({ ...currentNode, config: { ...currentNode.config, concurrency: 3 } });
                    }
                  }}
                />
              </div>
            )}
            
            {/* 外部工具显示提示信息 */}
            {(currentNode.execution_type === 'external_command' || currentNode.execution_type === 'external') && (
              <div style={{ 
                marginBottom: '16px', 
                padding: '12px', 
                background: 'rgba(255, 193, 7, 0.1)', 
                borderRadius: '4px',
                border: '1px solid rgba(255, 193, 7, 0.3)'
              }}>
                <div style={{ color: '#ffc107', fontSize: '12px' }}>
                  ⚠️ 外部工具使用其自身的并发控制，超时时间为程序总体超时
                </div>
              </div>
            )}
            
            {/* 端口扫描专用配置 */}
            {(currentNode.name.includes('端口扫描') || currentNode.toolType === 'port-scan') && (
              <div style={{ 
                marginTop: '24px', 
                padding: '16px', 
                background: 'rgba(24, 144, 255, 0.1)', 
                borderRadius: '4px',
                border: '1px solid rgba(24, 144, 255, 0.3)'
              }}>
                <div style={{ marginBottom: '12px', fontWeight: 600, color: 'var(--primary)' }}>
                  🔍 端口扫描配置
                </div>
                
                <div style={{ display: 'flex', gap: '16px', marginBottom: '12px' }}>
                  <div style={{ flex: 1 }}>
                    <label style={{ color: 'var(--text-primary)', marginBottom: '4px', display: 'block', fontSize: '12px' }}>
                      扫描模式
                    </label>
                    <Select
                      style={{ width: '100%' }}
                      value={currentNode.config?.ports || 'top1000'}
                      onChange={value => {
                        const newConfig: Record<string, any> = { ...currentNode.config, ports: value };
                        // 切换离开custom模式时清除customPorts，避免残留影响
                        if (value !== 'custom') delete newConfig.customPorts;
                        setCurrentNode({ ...currentNode, config: newConfig });
                      }}
                      size="small"
                    >
                      <Select.Option value="quick">⚡ 精简端口</Select.Option>
                      <Select.Option value="web">🌐 Web端口</Select.Option>
                      <Select.Option value="top100">🔝 Top100</Select.Option>
                      <Select.Option value="top1000">🚀 Top1000</Select.Option>
                      <Select.Option value="rce">🔥 RCE端口</Select.Option>
                      <Select.Option value="common">📋 常用端口</Select.Option>
                      <Select.Option value="database">🗄️ 数据库</Select.Option>
                      <Select.Option value="all">⚠️ 全端口</Select.Option>
                      <Select.Option value="custom">✏️ 自定义</Select.Option>
                    </Select>
                  </div>
                  <div style={{ display: 'flex', alignItems: 'flex-end', paddingBottom: '4px' }}>
                    <Switch
                      checked={currentNode.config?.preCheck !== false}
                      onChange={checked => setCurrentNode({
                        ...currentNode,
                        config: { ...currentNode.config, preCheck: checked }
                      })}
                      size="small"
                      checkedChildren="测活"
                      unCheckedChildren="测活"
                    />
                    <Tooltip title="先通过Ping+TCP探测检测目标存活性，过滤不存活目标">
                      <QuestionCircleOutlined style={{ color: 'var(--text-secondary)', marginLeft: '4px', fontSize: '12px' }} />
                    </Tooltip>
                  </div>
                </div>
                
                {currentNode.config?.ports === 'custom' && (
                  <Input
                    placeholder="输入端口，如：80,443,8000-9000"
                    style={{ fontFamily: 'Monaco, Consolas, monospace', marginBottom: '8px' }}
                    size="small"
                    value={currentNode.config?.customPorts || ''}
                    onChange={e => setCurrentNode({
                      ...currentNode,
                      config: { ...currentNode.config, customPorts: e.target.value }
                    })}
                  />
                )}
                
                <div style={{ fontSize: '11px', color: 'var(--text-secondary)' }}>
                  💡 精简10个 | Web37个 | Top100约97个 | RCE32个高危 | 数据库8个
                </div>
              </div>
            )}

            {/* 文件泄露扫描专用配置 */}
            {(currentNode.name.includes('文件泄露') || currentNode.name.includes('file leak')) && (
              <div style={{ 
                marginTop: '24px', 
                padding: '16px', 
                background: 'rgba(250, 140, 22, 0.1)', 
                borderRadius: '4px',
                border: '1px solid rgba(250, 140, 22, 0.3)'
              }}>
                <div style={{ marginBottom: '12px', fontWeight: 600, color: '#fa8c16' }}>
                  🗂️ 文件泄露扫描配置
                </div>
                <div style={{ marginBottom: '16px' }}>
                  <label style={{ color: 'var(--text-primary)', marginBottom: '8px', display: 'block' }}>
                    扫描模式：
                  </label>
                  <Select
                    mode="multiple"
                    style={{ width: '100%' }}
                    value={currentNode.config?.scan_modes || ['smart_dict', 'backup']}
                    onChange={value => setCurrentNode({
                      ...currentNode,
                      config: { ...currentNode.config, scan_modes: value }
                    })}
                    placeholder="选择扫描模式"
                  >
                    <Select.Option value="smart_dict">📚 智能字典模式（全部字典1000+）</Select.Option>
                    <Select.Option value="backup">💾 备份文件扫描（暴力破解）</Select.Option>
                    <Select.Option value="wayback">🌐 Wayback历史路径</Select.Option>
                    <Select.Option value="crawler">🕷️ 智能爬虫扫描</Select.Option>
                  </Select>
                  
                  <div style={{ fontSize: '11px', color: 'var(--text-secondary)', marginTop: '8px' }}>
                    💡 智能字典模式使用全部字典文件（config/backup/source/log/sensitive/apikey/admin/custom），备份文件扫描针对备份文件进行暴力破解
                  </div>
                </div>
              </div>
            )}
          </div>
          );
        })()}
       </Modal>
      </div>

      {/* 右侧工具面板 */}
      <div className="tool-chain-sidebar" style={{
        width: '350px',
        height: '100%',
        display: 'flex',
        flexDirection: 'row'
      }}>
        {/* 分类侧边栏 */}
        <div className="tool-chain-category-list" style={{
          width: '120px',
          height: '100%',
          display: 'flex',
          flexDirection: 'column'
        }}>
          <div style={{
            padding: '12px 8px',
            borderBottom: '1px solid var(--border)',
            color: 'var(--text-primary)',
            fontWeight: 'bold',
            fontSize: '12px',
            textAlign: 'center'
          }}>
            分类
          </div>
          <div style={{
            flex: 1,
            overflowY: 'auto',
            padding: '4px'
          }}>
            {categories.map(category => (
              <div
                key={category}
                onClick={() => setSelectedCategory(category)}
                className={`tool-chain-category-item ${selectedCategory === category ? 'active' : ''}`}
                style={{
                  padding: '8px 12px',
                  margin: '2px 0',
                  border: selectedCategory === category ? '1px solid var(--primary)' : '1px solid transparent',
                  borderRadius: '4px',
                  cursor: 'pointer',
                  fontSize: '11px',
                  textAlign: 'center',
                  transition: 'all 0.2s',
                  wordBreak: 'break-all'
                }}
              >
                {category}
              </div>
            ))}
          </div>
        </div>

        {/* 工具列表 */}
        <div style={{
          flex: 1,
          height: '100%',
          display: 'flex',
          flexDirection: 'column'
        }}>
          <div style={{
            padding: '12px 16px',
            borderBottom: '1px solid var(--border)',
            color: 'var(--text-primary)',
            fontWeight: 'bold',
            fontSize: '12px',
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center'
          }}>
            <span>工具库</span>
            <span style={{ color: 'var(--text-secondary)', fontSize: '10px' }}>
              ({filteredTools.length})
            </span>
          </div>
          <div style={{
            flex: 1,
            overflowY: 'auto',
            padding: '8px'
          }}>
            {filteredTools.map(tool => (
            <div
              key={tool.id}
              draggable
              onDragStart={(e) => {
                e.dataTransfer.setData('application/json', JSON.stringify(tool));
                e.dataTransfer.effectAllowed = 'copy';
                e.currentTarget.style.opacity = '0.5';
              }}
              onDragEnd={(e) => {
                e.currentTarget.style.opacity = '1';
              }}
              className="tool-chain-tool-item"
              style={{
                padding: '8px 12px',
                margin: '4px 0',
                borderRadius: '6px',
                cursor: 'grab',
                fontSize: '12px',
                display: 'flex',
                alignItems: 'center',
                gap: '8px',
                transition: 'all 0.2s',
                userSelect: 'none'
              }}
            >
              <span style={{ fontSize: '14px' }}>{tool.icon}</span>
              <div style={{ flex: 1 }}>
                <div style={{ fontWeight: 'bold', marginBottom: '2px' }}>
                  {tool.name}
                </div>
                <div style={{ fontSize: '10px', color: 'var(--text-secondary)' }}>
                  {tool.module}
                </div>
              </div>
            </div>
                      ))}
          </div>
        </div>
      </div>
    </div>
   );
 };
 
 export default ToolChainFlow; 
