'use client';

import React, { useState, useEffect, useCallback } from 'react';
import { 
  App,
  Form,
  Input,
  Select,
  Button,
  Progress,
  Tag
} from 'antd';
import { 
  PlayCircleOutlined
} from '@ant-design/icons';
import { useParams, useRouter } from 'next/navigation';
import apiService from '../../../api/apiService';
import { parseAttackChainStructure, type AttackChainNode, type ParsedAttackChain } from '../../../../utils/attackChainParser';
import { ToolWorkspaceShell } from '@/components/layout/ToolWorkspaceShell';
import { evaluateProxyPoolReadiness } from '@/utils/proxyPoolGuard';

const { TextArea } = Input;
const { Option } = Select;

interface AttackChain {
  id: string;
  name: string;
  description?: string;
  tool_nodes?: any[];
  tool_edges?: any[];
  created_at?: string;
  updated_at?: string;
}

export default function InfoGatheringPage() {
  const { message, modal } = App.useApp();
  const params = useParams();
  const router = useRouter();
  const [form] = Form.useForm();
  const projectIdParam = Array.isArray(params.id) ? params.id[0] : params.id;
  const projectId = projectIdParam ? parseInt(projectIdParam, 10) : undefined;
  
  const [loading, setLoading] = useState(false);
  const [chains, setChains] = useState<AttackChain[]>([]);
  const [selectedChain, setSelectedChain] = useState<AttackChain | null>(null);
  const [targetList, setTargetList] = useState<string>('');
  const [executionStatus, setExecutionStatus] = useState<'idle' | 'running' | 'completed' | 'error'>('idle');
  const [executionProgress, setExecutionProgress] = useState(0);
  const [activeExecutionId, setActiveExecutionId] = useState<string | null>(null);

  const isExecutionActive = useCallback((status?: string) => {
    const normalized = String(status || '').toLowerCase();
    return normalized === 'pending' || normalized === 'queued' || normalized === 'running';
  }, []);

  const syncExecutionSummary = useCallback((execution: any) => {
    if (!execution?.id) {
      return;
    }

    const status = String(execution.status || '').toLowerCase();
    const nextProgress = Number(execution.progress ?? 0);

    setActiveExecutionId(String(execution.id));

    if (isExecutionActive(status)) {
      setExecutionStatus('running');
      setExecutionProgress(nextProgress);
      return;
    }

    if (status === 'completed') {
      setExecutionStatus('completed');
      setExecutionProgress(100);
      return;
    }

    if (status === 'failed') {
      setExecutionStatus('error');
      setExecutionProgress(nextProgress);
      return;
    }

    setExecutionStatus('idle');
    setExecutionProgress(0);
  }, [isExecutionActive]);

  const restoreLatestExecution = useCallback(async () => {
    if (!projectId || Number.isNaN(projectId)) {
      return;
    }

    try {
      const response = await apiService.executions.getByProject(projectId, { page: 1, size: 1, order: 'desc' });
      const latestExecution = Array.isArray(response?.data) ? response.data[0] : null;

      if (!latestExecution?.id) {
        setActiveExecutionId(null);
        setExecutionStatus('idle');
        setExecutionProgress(0);
        return;
      }

      syncExecutionSummary(latestExecution);
    } catch (error) {
      console.error('恢复攻击链执行状态失败:', error);
    }
  }, [projectId, syncExecutionSummary]);

  const refreshExecution = useCallback(async () => {
    if (!projectId || !activeExecutionId) {
      return;
    }

    try {
      const response = await apiService.executions.getByProjectAndId(projectId, activeExecutionId);
      const execution = response?.data ?? response;
      if (execution?.id) {
        syncExecutionSummary(execution);
      }
    } catch (error) {
      console.error('刷新攻击链执行状态失败:', error);
    }
  }, [activeExecutionId, projectId, syncExecutionSummary]);

  useEffect(() => {
    loadAttackChains();
  }, []);

  useEffect(() => {
    void restoreLatestExecution();
  }, [restoreLatestExecution]);

  useEffect(() => {
    if (executionStatus !== 'running' || !activeExecutionId) {
      return;
    }

    void refreshExecution();
    const timer = window.setInterval(() => {
      void refreshExecution();
    }, 3000);

    return () => {
      window.clearInterval(timer);
    };
  }, [activeExecutionId, executionStatus, refreshExecution]);

  const ensureProxyPoolReady = async () => {
    try {
      const response = await apiService.proxyPool.getConfig();
      const readiness = evaluateProxyPoolReadiness(response?.data ?? response);
      if (readiness.ready) {
        return true;
      }
      modal.warning({
        title: readiness.title,
        content: (
          <div>
            <p>{readiness.message}</p>
            <p style={{ marginBottom: 0 }}>
              当前代理：总数 {readiness.total}，已启用 {readiness.enabled}，非失败 {readiness.nonDead}
            </p>
          </div>
        ),
        okText: '知道了',
      });
      return false;
    } catch (error) {
      console.warn('读取代理池配置失败，按未开启全局代理池处理:', error);
      return true;
    }
  };

  // 启动攻击链
  const handleStartAttack = async () => {
    if (!selectedChain) {
      message.error('请先选择攻击链');
      return;
    }

    if (!targetList.trim()) {
      message.error('请输入目标列表');
      return;
    }

    if (!(await ensureProxyPoolReady())) {
      return;
    }

    try {
      setExecutionStatus('running');
      setExecutionProgress(0);
      
      const targets = targetList.split('\n').filter(t => t.trim());
      const formValues = form.getFieldsValue();
      
      console.log('🚀 启动攻击链:', {
        chainId: selectedChain.id,
        chainIdType: typeof selectedChain.id,
        chainName: selectedChain.name,
        targets,
        values: formValues
      });
      
      // 调用API启动攻击链，传递项目ID
      const response = await apiService.attackChains.execute(selectedChain.id, targetList, formValues, projectId);
      
      console.log('🚀 启动攻击链API响应:', response);
      if (response?.success === false) {
        throw new Error(response.message || '启动攻击链失败');
      }
      
      // 从响应中提取执行ID
      let executionId = null;
      if (response?.data?.execution_id) {
        executionId = response.data.execution_id;
      } else if (response?.execution_id) {
        executionId = response.execution_id;
      } else if (response?.id) {
        executionId = response.id;
      }
      
      console.log('🔍 提取的执行ID:', executionId);
      if (executionId) {
        setActiveExecutionId(String(executionId));
      }
      
      message.success('攻击链启动成功！正在跳转到进度页面...');
      
      // 延迟跳转，携带执行ID参数
      setTimeout(() => {
        if (executionId) {
          router.push(`/projects/${params.id}/progress?executionId=${executionId}`);
        } else {
          // 如果没有执行ID，尝试使用攻击链ID构造一个临时ID
          const tempExecutionId = `exec_${selectedChain.id}_${Date.now()}`;
          console.log('⚠️ 未获取到执行ID，使用临时ID:', tempExecutionId);
          router.push(`/projects/${params.id}/progress?executionId=${tempExecutionId}`);
        }
      }, 1000);
      
    } catch (error) {
      console.error('启动攻击链失败:', error);
      message.error('启动攻击链失败: ' + (error instanceof Error ? error.message : String(error)));
      setExecutionStatus('error');
    }
  };

  // 停止攻击链
  const handleStopAttack = async () => {
    if (!activeExecutionId) {
      message.warning('当前没有执行中的攻击链');
      return;
    }

    try {
      await apiService.executions.stop(activeExecutionId);
      setExecutionStatus('idle');
      setExecutionProgress(0);
      setActiveExecutionId(null);
      message.success('攻击链已停止');
    } catch (error) {
      console.error('停止攻击链失败:', error);
      message.error('停止攻击链失败');
    }
  };

  const loadAttackChains = async () => {
    try {
      setLoading(true);
      console.log('开始加载攻击链...');
      
      const response = await apiService.attackChains.getAll();
      console.log('🔍 攻击链API原始响应:', response);
      console.log('🔍 响应类型:', typeof response);
      console.log('🔍 响应键:', Object.keys(response || {}));
      console.log('🔍 响应.items:', response?.items);
      console.log('🔍 响应.data:', response?.data);
      
      // 特别检查tool_nodes字段的格式
      if (response.items && Array.isArray(response.items)) {
        response.items.forEach((chain: any, index: number) => {
          console.log(`攻击链 ${index + 1} (${chain.name}):`);
          console.log('- tool_nodes类型:', typeof chain.tool_nodes);
          console.log('- tool_nodes内容:', chain.tool_nodes);
          if (typeof chain.tool_nodes === 'string') {
            try {
              const parsed = JSON.parse(chain.tool_nodes);
              console.log('- 解析后的tool_nodes:', parsed);
            } catch (e) {
              console.log('- tool_nodes JSON解析失败:', e);
            }
          }
        });
      }
      
      // 尝试多种可能的响应格式
      let chainsData = [];
      
            if (Array.isArray(response)) {
        console.log('响应格式: 直接数组');
        chainsData = response;
      } else if (response.success && response.data && Array.isArray(response.data.items)) {
        console.log('响应格式: response.data.items 数组');
        chainsData = response.data.items;
      } else if (response.success && Array.isArray(response.data)) {
        console.log('响应格式: response.data 数组');
        chainsData = response.data;
      } else if (response.data?.success && Array.isArray(response.data.data)) {
        console.log('响应格式: response.data.data 数组');
        chainsData = response.data.data;
      } else if (Array.isArray(response.chains)) {
        console.log('响应格式: response.chains 数组');
        chainsData = response.chains;
      } else if (response.data && Array.isArray(response.data.chains)) {
        console.log('响应格式: response.data.chains 数组');
        chainsData = response.data.chains;
      } else if (response.items && Array.isArray(response.items)) {
        console.log('响应格式: response.items 数组');
        chainsData = response.items;
      } else {
        console.log('未识别的响应格式，使用空数组');
        console.log('响应结构:', JSON.stringify(response, null, 2));
        chainsData = [];
      }
      
      console.log('最终解析出的攻击链数据:', chainsData);
      console.log('攻击链数量:', chainsData.length);
      
      // 详细分析第一个攻击链的结构
      if (chainsData.length > 0) {
        const firstChain = chainsData[0];
        console.log('🔍 第一个攻击链详细结构:');
        console.log('- ID:', firstChain.id);
        console.log('- Name:', firstChain.name);
        console.log('- Modules:', firstChain.modules);
        console.log('- ToolNodes:', firstChain.ToolNodes || firstChain.tool_nodes);
        console.log('- Config:', firstChain.config);
        
        // 如果有modules，分析每个module的连接关系
        if (firstChain.modules && Array.isArray(firstChain.modules)) {
          console.log('🔗 模块连接关系分析:');
          firstChain.modules.forEach((module: any) => {
            console.log(`模块 ${module.name}:`);
            console.log(`  - ID: ${module.id}`);
            console.log(`  - ParentID: ${module.parentId || module.parent_id || 'none'}`);
            console.log(`  - Children: [${(module.children || []).join(', ')}]`);
            console.log(`  - Tools: ${module.tools?.length || 0} 个工具`);
          });
        }
        
        // 如果有ToolNodes，分析tool nodes的连接关系
        const toolNodes = firstChain.ToolNodes || firstChain.tool_nodes;
        if (toolNodes && Array.isArray(toolNodes)) {
          console.log('🔗 工具节点连接关系分析:');
          toolNodes.forEach((node: any) => {
            console.log(`节点 ${node.name || node.Name}:`);
            console.log(`  - ID: ${node.id}`);
            console.log(`  - ParentID: ${node.parent_id || node.parentId || 'none'}`);
            console.log(`  - Children: [${(node.children || []).join(', ')}]`);
          });
        }
      }
      
      setChains(chainsData);
      
      // 如果有攻击链，设置默认选中第一个
      if (chainsData && chainsData.length > 0) {
        const defaultChain = chainsData[0];
        console.log('设置默认选中攻击链:', defaultChain);
        setSelectedChain(defaultChain);
        form.setFieldsValue({ chainId: defaultChain.id });
        }
      
    } catch (error) {
      console.error('加载攻击链失败:', error);
      message.error('加载攻击链失败: ' + (error instanceof Error ? error.message : String(error)));
      setChains([]);
    } finally {
      setLoading(false);
    }
  };

  const createTestAttackChain = () => {
    const testChain: AttackChain = {
      id: 'test-chain-1',
      name: 'test3',
      description: '演示用的测试攻击链',
        tool_nodes: [
          {
          id: 'node_1',
          name: '智能目标处理器',
          tool_name: 'intelligent_target_processor',
          type: 'processor'
          },
          {
          id: 'node_2', 
          name: 'ICP备案查询',
          tool_name: 'icp_lookup',
          type: 'collector'
        },
        {
          id: 'node_3',
          name: '子域名收集', 
          tool_name: 'subdomain_collector',
          type: 'collector'
          },
          {
          id: 'node_4',
          name: '端口扫描',
          tool_name: 'port_scanner', 
          type: 'scanner'
          },
          {
          id: 'node_5',
          name: 'URL资产构造',
          tool_name: 'url_constructor',
          type: 'aggregator'
          },
          {
          id: 'node_6',
          name: 'URL测活',
          tool_name: 'url_alive_check',
          type: 'scanner'
      },
      {
          id: 'node_7',
          name: '指纹识别',
          tool_name: 'fingerprint_scanner',
          type: 'scanner'
        }
      ],
      tool_edges: [
        { source: 'node_1', target: 'node_2' }, // 智能目标处理器 -> ICP备案查询
        { source: 'node_1', target: 'node_3' }, // 智能目标处理器 -> 子域名收集  
        { source: 'node_1', target: 'node_4' }, // 智能目标处理器 -> 端口扫描
        { source: 'node_2', target: 'node_3' }, // ICP备案查询 -> 子域名收集 (汇聚)
        { source: 'node_3', target: 'node_5' }, // 子域名收集 -> URL资产构造
        { source: 'node_4', target: 'node_5' }, // 端口扫描 -> URL资产构造 (汇聚)
        { source: 'node_5', target: 'node_6' }, // URL资产构造 -> URL测活
        { source: 'node_6', target: 'node_7' }  // URL测活 -> 指纹识别
        ]
    };

    setChains([testChain]);
    setSelectedChain(testChain);
    form.setFieldsValue({ chainId: testChain.id });
    message.success('已加载测试攻击链');
  };

  const handleChainChange = (chainId: string) => {
    const chain = chains.find(c => c.id === chainId);
    console.log('🔍 [攻击链选择] chainId:', chainId, typeof chainId);
    console.log('🔍 [攻击链选择] 找到的chain:', chain);
    console.log('🔍 [攻击链选择] 所有可用chains:', chains.map(c => ({ id: c.id, type: typeof c.id, name: c.name })));
    setSelectedChain(chain || null);
  };

  // 攻击链流程展示组件
  const renderAttackChainFlow = (parsedChain: ParsedAttackChain) => {
    // 获取节点等待状态的显示文本
    const getWaitingStatus = (node: AttackChainNode) => {
      if (!node.inputs || node.inputs.length === 0) {
        return '就绪'; // 起始节点
      }
      
      // 获取输入节点的名称
      const inputNodeNames = node.inputs.map(inputId => {
        const inputNode = parsedChain.executionFlow.find(n => n.id === inputId);
        return inputNode?.name || inputId.slice(-4); // 显示名称或ID后4位
      });
      
      if (inputNodeNames.length === 1) {
        return `待完成${inputNodeNames[0]}`;
      } else if (inputNodeNames.length > 1) {
        return `待完成${inputNodeNames.join('+')}`;
      }
      
      return '配置中';
    };
    if (!parsedChain.startNode.id) {
      return (
        <div style={{ padding: '20px', textAlign: 'center', color: '#888', fontSize: '14px' }}>
          暂无攻击链数据
        </div>
      );
    }

    // 渲染单个节点
    const renderNode = (node: AttackChainNode, size: 'small' | 'medium' = 'medium') => {
      const config = size === 'small' 
        ? { padding: '4px 8px', fontSize: '10px', minWidth: '100px' }
        : { padding: '6px 12px', fontSize: '11px', minWidth: '120px' };

      const getNodeStyle = () => {
        if (node.isSyncPoint) {
          return {
            background: 'linear-gradient(135deg, rgba(24, 144, 255, 0.15), rgba(24, 144, 255, 0.05))',
            border: '2px solid rgba(24, 144, 255, 0.6)',
            borderRadius: '8px',
            boxShadow: '0 0 8px rgba(24, 144, 255, 0.3)'
          };
        } else if (node.isParallel) {
          return {
            background: 'linear-gradient(135deg, rgba(255, 193, 7, 0.15), rgba(255, 193, 7, 0.05))',
            border: '2px solid rgba(255, 193, 7, 0.6)',
            borderRadius: '8px',
            boxShadow: '0 0 8px rgba(255, 193, 7, 0.3)'
          };
        } else {
          return {
            background: 'var(--node-bg, rgba(0, 80, 179, 0.1))',
            border: '1px solid var(--node-border, rgba(0, 80, 179, 0.3))',
            borderRadius: '6px'
          };
    }
      };
      
      return (
        <div style={{ ...getNodeStyle(), padding: config.padding, minWidth: config.minWidth, position: 'relative', cursor: 'pointer', transition: 'all 0.3s ease' }}>
                           {node.isSyncPoint && (
                   <div style={{ position: 'absolute', top: '-6px', right: '-6px', background: '#1890ff', color: '#fff', fontSize: '8px', padding: '1px 4px', borderRadius: '3px', fontWeight: 'bold' }}>同步</div>
                 )}
                 {node.isParallel && (
                   <div style={{ position: 'absolute', top: '-6px', right: '-6px', background: '#ffc107', color: '#000', fontSize: '8px', padding: '1px 4px', borderRadius: '3px', fontWeight: 'bold' }}>分支</div>
                 )}
          <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
            <div style={{ width: '8px', height: '8px', borderRadius: '50%', background: 'var(--primary)', flexShrink: 0 }} />
            <div style={{ flex: 1, minWidth: 0 }}>
              <div style={{ color: 'var(--text-primary)', fontSize: config.fontSize, fontWeight: 'bold', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                {node.name}
              </div>
              {/* 显示等待的前置工具 */}
              <div style={{ color: 'var(--text-secondary)', fontSize: '8px' }}>
                {getWaitingStatus(node)}
              </div>
              {node.isSyncPoint && node.waitFor && (
                <div style={{ color: 'var(--primary)', fontSize: '7px', marginTop: '2px' }}>
                  等待 {node.waitFor.length} 个前置节点
                </div>
              )}
            </div>
          </div>
        </div>
      );
    };

    return (
      <div className="info-panel" style={{ padding: '20px', borderRadius: '10px' }}>
        <div style={{ color: 'var(--primary)', fontSize: '14px', fontWeight: 'bold', marginBottom: '15px', textAlign: 'center' }}>
          攻击链执行流程
        </div>
        
        <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
          {parsedChain.parallelGroups.map((group, groupIndex) => (
            <div key={groupIndex} style={{ display: 'flex', alignItems: 'center', gap: '15px' }}>
              {/* 层级标签 - 横向显示在左边 */}
              <div style={{ 
                minWidth: '60px', 
                color: 'var(--text-secondary)', 
                fontSize: '10px', 
                fontWeight: 'bold',
                textAlign: 'center',
                background: 'var(--card-bg)',
                border: '1px solid var(--border)',
                borderRadius: '4px',
                padding: '4px 6px'
              }}>
                第{groupIndex + 1}层
                {group.length > 1 && <br />}
                {group.length > 1 && <span style={{ fontSize: '8px' }}>({group.length}并行)</span>}
              </div>
              
              {/* 节点内容区域 */}
              <div style={{ flex: 1 }}>
                {group.length === 1 ? (
                  renderNode(group[0], 'medium')
                ) : (
                  <div style={{ display: 'flex', gap: '12px', flexWrap: 'wrap' }}>
                    {group.map((node, nodeIndex) => (
                      <div key={node.id} style={{ 
                        background: 'rgba(255, 193, 7, 0.05)', 
                        border: '1px solid rgba(255, 193, 7, 0.2)', 
                        borderRadius: '8px', 
                        padding: '8px', 
                        minWidth: '140px', 
                        maxWidth: '180px',
                        position: 'relative'
                      }}>
                        <div style={{ color: '#ffc107', fontSize: '8px', textAlign: 'center', marginBottom: '4px', fontWeight: 'bold' }}>
                          分支{nodeIndex + 1}
                        </div>
                        {renderNode(node, 'small')}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          ))}
        </div>

      </div>
    );
  };

  const renderAttackChainDetails = () => {
    if (!selectedChain) {
      return (
        <div style={{
          padding: '40px',
          textAlign: 'center',
          color: '#666',
          fontSize: '16px'
        }}>
          请选择一个攻击链查看详情
        </div>
      );
    }

    // 使用新的解析器解析攻击链
    const parsedChain = parseAttackChainStructure(selectedChain);
    
    return (
      <div style={{ padding: '20px' }}>

        {/* 攻击链流程图 */}
        {renderAttackChainFlow(parsedChain)}


      </div>
    );
  };

  const executionStateColor =
    executionStatus === 'running'
      ? 'processing'
      : executionStatus === 'completed'
        ? 'success'
        : executionStatus === 'error'
          ? 'error'
          : 'default';

  const executionStateLabel =
    executionStatus === 'running'
      ? '运行中'
      : executionStatus === 'completed'
        ? '已完成'
        : executionStatus === 'error'
          ? '异常'
          : '待命';

  return (
    <ToolWorkspaceShell
      title="项目信息收集"
      meta={
        <>
          <span>项目 {projectId ?? '-'}</span>
          <span>攻击链 {chains.length}</span>
          <span>{activeExecutionId ? `执行 ${activeExecutionId}` : '未运行'}</span>
        </>
      }
      badges={<Tag color={executionStateColor}>{executionStateLabel}</Tag>}
      sidebarWidth={340}
      sidebar={
        <div className="app-inline-stack">
          {activeExecutionId ? (
            <Button size="small" type="primary" onClick={() => router.push(`/projects/${params.id}/progress?executionId=${activeExecutionId}`)} className="tool-page-primary-btn">
              查看进度
            </Button>
          ) : null}
            <div className="tool-sidebar-card">
              <div className="tool-sidebar-card-header">
                <PlayCircleOutlined />
                <span>执行配置</span>
              </div>
              <div className="tool-sidebar-card-body">
                <Form form={form} layout="vertical">
                <Form.Item label={<span className="project-info-label">目标列表</span>} style={{ marginBottom: 24 }}>
                  <TextArea
                    className="tool-page-textarea project-info-textarea"
                    placeholder="请输入目标，每行一个：&#10;example.com&#10;192.168.1.1&#10;https://example.com"
                    rows={8}
                    value={targetList}
                    onChange={(e) => setTargetList(e.target.value)}
                  />
                  <div className="project-info-target-meta">
                    <span>支持域名、IP、URL</span>
                    <span className={targetList ? 'project-info-target-count active' : 'project-info-target-count'}>
                      {targetList.split('\n').filter(t => t.trim()).length} 个目标
                    </span>
                  </div>
                </Form.Item>

                <Form.Item
                  label={<span className="project-info-label">选择攻击链</span>}
                  name="chainId"
                  rules={[{ required: true, message: '请选择攻击链' }]}
                  style={{ marginBottom: 16 }}
                >
                  <Select
                    className="project-info-chain-select"
                    placeholder="请选择执行流程"
                    onChange={handleChainChange}
                    loading={loading}
                    optionLabelProp="label"
                  >
                    {chains.map(chain => (
                      <Option key={chain.id} value={chain.id} label={chain.name}>
                        <div className="project-info-chain-option">
                          <div className="project-info-chain-name">{chain.name}</div>
                          <div className="project-info-chain-description">{chain.description || '无描述'}</div>
                        </div>
                      </Option>
                    ))}
                  </Select>
                </Form.Item>

                {selectedChain ? (
                  <div className="app-message-strip project-info-chain-panel">
                    <div className="app-message-copy">
                      <div className="app-message-title">攻击链描述</div>
                      <div className="app-message-text">
                      {selectedChain.description || '暂无描述信息'}
                      </div>
                    </div>
                  </div>
                ) : null}
              </Form>
            </div>
          </div>

          <div className="tool-sidebar-card">
            <div className="tool-sidebar-card-header">
              <span>执行控制</span>
            </div>
            <div className="tool-sidebar-card-body compact">
              {executionStatus === 'running' ? (
                <div className="project-info-progress-card">
                  <div className="project-info-progress-head">
                    <span>执行中...</span>
                    <span>{Math.round(executionProgress)}%</span>
                  </div>
                  <Progress percent={Math.round(executionProgress)} showInfo={false} strokeColor="var(--primary)" size="small" />
                  {activeExecutionId ? (
                    <div className="project-info-progress-meta">
                      当前执行 ID: {activeExecutionId}
                    </div>
                  ) : null}
                </div>
              ) : null}

              <Button
                type="primary"
                block
                size="large"
                icon={<PlayCircleOutlined />}
                onClick={handleStartAttack}
                loading={executionStatus === 'running'}
                className="tool-page-primary-btn project-info-launch-btn"
              >
                {executionStatus === 'running' ? '正在执行' : '启动任务'}
              </Button>

              {activeExecutionId && executionStatus === 'running' ? (
                <div className="project-info-action-row">
                  <Button
                    className="project-info-action-button"
                    onClick={() => router.push(`/projects/${params.id}/progress?executionId=${activeExecutionId}`)}
                  >
                    继续查看
                  </Button>
                  <Button danger className="project-info-action-button" onClick={handleStopAttack}>
                    停止执行
                  </Button>
                </div>
              ) : null}
            </div>
          </div>
        </div>
      }
    >
      <div className="tool-pane">
        <div className="tool-pane-header">
          <div className="tool-pane-title">
            <PlayCircleOutlined />
            <span>流程预览</span>
          </div>
          {selectedChain ? <Tag color="blue">{selectedChain.name}</Tag> : null}
        </div>
        <div className="tool-pane-body">
          {renderAttackChainDetails()}
        </div>
      </div>
    </ToolWorkspaceShell>
  );
}
