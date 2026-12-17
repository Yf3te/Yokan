'use client';

import React, { useState, useEffect } from 'react';
import { 
  App,
  Card, 
  Table, 
  Tag, 
  Button, 
  Space, 
  Input, 
  Select, 
  Badge,
  Tooltip,
  Modal,
  Descriptions,
  Alert,
  Statistic,
  Row,
  Col,
  Progress
} from 'antd';
import { 
  LinkOutlined, 
  SearchOutlined, 
  BugOutlined, 
  EyeOutlined,
  PlayCircleOutlined,
  ReloadOutlined,
  FilterOutlined
} from '@ant-design/icons';
import apiService from '../../api/apiService';

const { Option } = Select;
const { Search } = Input;

interface FingerprintToPOCProps {
  fingerprintResults: any[];
  onTriggerScan?: (fingerprintResultId: number, pocIds: number[]) => void;
  pocScanData?: {fingerprints: any[], url: string, timestamp: number} | null;
}

interface POCMapping {
  fingerprint_result_id: number;
  url: string;
  fingerprints: any[];
  matched_pocs: POC[];
  scan_status?: 'pending' | 'running' | 'completed' | 'failed';
  scan_progress?: number;
  vuln_count?: number;
}

interface POC {
  id: number;
  name: string;
  severity: string;
  tags: string[];
  description?: string;
  author?: string;
  references?: string;
  created_at: string;
  confidence_score?: number;
  matched_fingerprints?: string[]; // 匹配的指纹列表
}

const normalizePOCListFromResponse = (payload: any): POC[] => {
  const data = payload?.data ?? payload;
  const candidates = [
    data,
    data?.data,
    data?.data?.pocs,
    data?.data?.items,
    data?.data?.matched_pocs,
    data?.pocs,
    data?.items,
    data?.matched_pocs,
    data?.results,
  ];

  for (const candidate of candidates) {
    if (Array.isArray(candidate)) {
      return candidate as POC[];
    }
  }
  return [];
};

const FingerprintToPOC: React.FC<FingerprintToPOCProps> = ({ 
  fingerprintResults, 
  onTriggerScan,
  pocScanData 
}) => {
  const { message } = App.useApp();
  const [mappings, setMappings] = useState<POCMapping[]>([]);
  const [loading, setLoading] = useState(false);
  const [searchText, setSearchText] = useState('');
  const [severityFilter, setSeverityFilter] = useState<string>('');
  const [selectedMapping, setSelectedMapping] = useState<POCMapping | null>(null);
  const [detailModalVisible, setDetailModalVisible] = useState(false);
  const [selectedPOCs, setSelectedPOCs] = useState<number[]>([]);
  const [stats, setStats] = useState({
    totalMappings: 0,
    totalPOCs: 0,
    highSeverityPOCs: 0,
    completedScans: 0
  });

  // 🔥 简化：从URL参数加载指纹和POC
  useEffect(() => {
    const urlParams = new URLSearchParams(window.location.search);
    const fingerprintsParam = urlParams.get('fingerprints');
    const urlParam = urlParams.get('url');
    
    if (fingerprintsParam && urlParam) {
      try {
        const fingerprints = JSON.parse(decodeURIComponent(fingerprintsParam));
        searchPOCsByFingerprints(fingerprints, urlParam);
      } catch (error) {
        console.error('解析URL参数失败:', error);
      }
    }
  }, []);

  // 🔥 监听pocScanData props变化，执行POC搜索
  useEffect(() => {
    if (pocScanData) {
      console.log('🔄 FingerprintToPOC检测到POC扫描数据变化:', pocScanData);
      
      try {
        console.log('📋 接收到的数据详情:', {
          hasData: !!pocScanData,
          hasFingerprints: !!(pocScanData && pocScanData.fingerprints),
          fingerprintsType: pocScanData && typeof pocScanData.fingerprints,
          fingerprintsLength: pocScanData && pocScanData.fingerprints && Array.isArray(pocScanData.fingerprints) ? pocScanData.fingerprints.length : 'not array',
          hasUrl: !!(pocScanData && pocScanData.url),
          url: pocScanData && pocScanData.url
        });
        
        // 执行POC搜索
        if (pocScanData.fingerprints && pocScanData.url) {
          console.log('🎯 执行POC搜索:', pocScanData);
          searchPOCsByFingerprints(pocScanData.fingerprints, pocScanData.url);
        } else {
          console.log('❌ 没有有效的POC扫描数据，原因:', {
            noFingerprints: !(pocScanData && pocScanData.fingerprints),
            noUrl: !(pocScanData && pocScanData.url)
          });
        }
      } catch (error) {
        console.error('处理POC扫描数据失败:', error);
      }
    }
  }, [pocScanData]);

  // 获取指纹到POC的映射关系
  const fetchFingerprintToPOCMappings = async () => {
    setLoading(true);
    try {
      const mappingPromises = fingerprintResults.map(async (result) => {
        try {
          // 根据指纹结果获取相关POC
          const response = await apiService.poc.getByFingerprintResult(result.id);
          if (response.data.success) {
            // 🔥 安全解析指纹数据
            let fingerprintsData = [];
            try {
              if (result.fingerprints) {
                if (typeof result.fingerprints === 'string') {
                  // 尝试解析JSON字符串
                  fingerprintsData = JSON.parse(result.fingerprints);
                } else if (Array.isArray(result.fingerprints)) {
                  // 如果已经是数组，直接使用
                  fingerprintsData = result.fingerprints;
                } else {
                  // 其他情况，转换为数组
                  fingerprintsData = [result.fingerprints];
                }
              }
            } catch (error) {
              console.error(`❌ 解析指纹数据失败 (URL: ${result.url}):`, error);
              console.error('原始数据:', result.fingerprints);
              // 如果JSON解析失败，尝试按逗号分割字符串
              if (typeof result.fingerprints === 'string') {
                fingerprintsData = result.fingerprints.split(',').map((fp: string) => ({
                  name: fp.trim(),
                  product: fp.trim()
                })).filter((fp: any) => fp.name);
              } else {
                fingerprintsData = [];
              }
            }

            // 🔥 安全处理matched_pocs数据
            let matchedPocs: POC[] = [];
            try {
              matchedPocs = normalizePOCListFromResponse(response);
            } catch (error) {
              console.error(`处理POC数据失败 (URL: ${result.url}):`, error);
              matchedPocs = [];
            }

            return {
              fingerprint_result_id: result.id,
              url: result.url,
              fingerprints: fingerprintsData,
              matched_pocs: Array.isArray(matchedPocs) ? matchedPocs : [],
              scan_status: result.scan_status || 'pending',
              scan_progress: result.scan_progress || 0,
              vuln_count: result.vuln_count || 0,
            };
          }
        } catch (error) {
          console.error(`获取指纹结果 ${result.id} 的POC映射失败:`, error);
        }
        return null;
      });

      const results = await Promise.all(mappingPromises);
      const validMappings = results.filter(Boolean) as POCMapping[];
      setMappings(validMappings);

      // 计算统计信息
      const totalPOCs = validMappings.reduce((sum, mapping) => sum + mapping.matched_pocs.length, 0);
      const highSeverityPOCs = validMappings.reduce((sum, mapping) => 
        sum + mapping.matched_pocs.filter(poc => 
          poc.severity === 'critical' || poc.severity === 'high'
        ).length, 0
      );
      const completedScans = validMappings.filter(mapping => 
        mapping.scan_status === 'completed'
      ).length;

      setStats({
        totalMappings: validMappings.length,
        totalPOCs,
        highSeverityPOCs,
        completedScans
      });

    } catch (error) {
      console.error('获取指纹到POC映射失败:', error);
      message.error('获取指纹到POC映射失败');
    } finally {
      setLoading(false);
    }
  };

  // 🔥 根据指纹搜索匹配的POC（参考Nuclei匹配逻辑）
  const searchPOCsByFingerprints = async (fingerprints: any, url: string) => {
    setLoading(true);
    try {
      console.log('🔍 开始搜索POC，原始指纹数据:', fingerprints, '类型:', typeof fingerprints);
      
      // 🔥 确保fingerprints是数组格式
      let fingerprintArray: string[] = [];
      
      if (Array.isArray(fingerprints)) {
        // 如果已经是数组，提取指纹名称
        fingerprintArray = fingerprints.map(fp => {
          if (typeof fp === 'string') {
            return fp;
          } else if (fp && typeof fp === 'object') {
            return fp.name || fp.product || fp.title || JSON.stringify(fp);
          }
          return String(fp);
        }).filter(Boolean);
      } else if (typeof fingerprints === 'string') {
        // 如果是字符串，尝试JSON解析或逗号分割
        try {
          const parsed = JSON.parse(fingerprints);
          if (Array.isArray(parsed)) {
            fingerprintArray = parsed.map(fp => typeof fp === 'string' ? fp : (fp.name || fp.product || fp.title || JSON.stringify(fp)));
          } else {
            fingerprintArray = [fingerprints];
          }
        } catch {
          // JSON解析失败，按逗号分割
          fingerprintArray = fingerprints.split(',').map(s => s.trim()).filter(Boolean);
        }
      } else if (fingerprints && typeof fingerprints === 'object') {
        // 如果是对象，尝试提取名称
        fingerprintArray = [fingerprints.name || fingerprints.product || fingerprints.title || JSON.stringify(fingerprints)];
      }
      
      if (fingerprintArray.length === 0) {
        message.warning('没有找到有效的指纹数据');
        setLoading(false);
        return;
      }
      
      console.log('✅ 处理后的指纹数组:', fingerprintArray);
      
      // 🔥 改进的匹配策略：为每个指纹单独搜索，然后合并结果
      const pocPromises = fingerprintArray.map(async (fp) => {
        try {
          console.log(`🔍 搜索指纹: ${fp}`);
          // ✅ 修复：使用 apiService 而不是直接 fetch，自动添加认证头
          const response = await apiService.poc.getByFingerprint(fp);
          
          console.log(`✅ 指纹 "${fp}" 搜索结果:`, response.data);
          
          if (response.data?.success) {
            const pocs = normalizePOCListFromResponse(response);
            return {
              fingerprint: fp,
              pocs,
              count: pocs.length
            };
          }
          return {
            fingerprint: fp,
            pocs: [],
            count: 0
          };
        } catch (error) {
          console.error(`❌ 搜索指纹 "${fp}" 失败:`, error);
          return {
            fingerprint: fp,
            pocs: [],
            count: 0
          };
        }
      });
      
      const pocResults = await Promise.all(pocPromises);
      
      // 合并并去重POC
      const allPOCs: POC[] = [];
      const pocIds = new Set<number>();
      const fingerprintPOCMap = new Map<string, POC[]>();
      
      pocResults.forEach(result => {
        console.log(`📊 指纹 "${result.fingerprint}" 找到 ${result.count} 个POC`);
        fingerprintPOCMap.set(result.fingerprint, result.pocs);
        
        result.pocs.forEach((poc: POC) => {
          if (!pocIds.has(poc.id)) {
            pocIds.add(poc.id);
            // 添加匹配的指纹信息
            poc.matched_fingerprints = [result.fingerprint];
            allPOCs.push(poc);
          } else {
            // 如果POC已存在，添加到匹配指纹列表
            const existingPOC = allPOCs.find(p => p.id === poc.id);
            if (existingPOC && existingPOC.matched_fingerprints) {
              existingPOC.matched_fingerprints.push(result.fingerprint);
            }
          }
        });
      });
      
      // 创建映射
      const mapping: POCMapping = {
        fingerprint_result_id: Date.now(), // 临时ID
        url,
        fingerprints: fingerprintArray.map((fp, index) => ({
          id: index,
          name: fp,
          confidence: 0.9
        })),
        matched_pocs: allPOCs,
        scan_status: 'pending',
        scan_progress: 0,
        vuln_count: 0
      };
      
      setMappings([mapping]);
      
      // 更新统计
      const highSeverityCount = allPOCs.filter(poc => 
        poc.severity === 'critical' || poc.severity === 'high'
      ).length;
      
      setStats({
        totalMappings: 1,
        totalPOCs: allPOCs.length,
        highSeverityPOCs: highSeverityCount,
        completedScans: 0
      });
      
      message.success(`找到 ${allPOCs.length} 个匹配的POC`);
    } catch (error) {
      console.error('搜索POC失败:', error);
      message.error('搜索POC失败');
    } finally {
      setLoading(false);
    }
  };

  // 触发POC扫描
  const triggerPOCScan = async (mapping: POCMapping, selectedPOCs?: number[]) => {
    try {
      const pocIds = selectedPOCs || mapping.matched_pocs.map(poc => poc.id);
      
      if (pocIds.length === 0) {
        message.warning('没有可扫描的POC');
        return;
      }

      message.loading('正在提交POC扫描任务...', 0);
      
      const response = await apiService.poc.tasks.submit({
        target: mapping.url,
        fingerprint_result_id: mapping.fingerprint_result_id,
        poc_ids: pocIds,
        task_name: `指纹映射扫描 - ${mapping.url}`,
        scan_type: 'fingerprint_mapping'
      });

      if (response.data.success) {
        message.destroy();
        message.success(`已提交 ${pocIds.length} 个POC的扫描任务`);
        
        // 更新映射状态
        setMappings(prev => prev.map(m => 
          m.fingerprint_result_id === mapping.fingerprint_result_id
            ? { ...m, scan_status: 'running', scan_progress: 0 }
            : m
        ));

        // 如果有回调函数，调用它
        if (onTriggerScan) {
          onTriggerScan(mapping.fingerprint_result_id, pocIds);
        }
      } else {
        message.destroy();
        message.error(response.data.message || '提交POC扫描任务失败');
      }
    } catch (error) {
      message.destroy();
      console.error('触发POC扫描失败:', error);
      message.error('触发POC扫描失败');
    }
  };

  // 查看映射详情
  const viewMappingDetail = (mapping: POCMapping) => {
    setSelectedMapping(mapping);
    setSelectedPOCs([]); // 清空之前的选择
    setDetailModalVisible(true);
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

  // 获取扫描状态标签
  const getScanStatusTag = (status?: string, progress?: number) => {
    switch (status) {
      case 'running':
        return (
          <div style={{ minWidth: '120px' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '4px' }}>
              <Tag color="processing">扫描中</Tag>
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
        return <Tag color="success">已完成</Tag>;
      case 'failed':
        return <Tag color="error">失败</Tag>;
      default:
        return <Tag color="default">待扫描</Tag>;
    }
  };

  // 过滤映射数据
  const filteredMappings = mappings.filter(mapping => {
    // 🔥 安全检查matched_pocs是否为数组
    const pocs = Array.isArray(mapping.matched_pocs) ? mapping.matched_pocs : [];
    
    // 🔥 额外的安全检查：确保pocs是数组
    if (!Array.isArray(pocs)) {
      console.warn('过滤时发现非数组的matched_pocs:', mapping);
      return false;
    }
    
    const matchesSearch = !searchText || 
      mapping.url.toLowerCase().includes(searchText.toLowerCase()) ||
      (pocs.length > 0 && pocs.some(poc => 
        poc.name && poc.name.toLowerCase().includes(searchText.toLowerCase())
      ));
    
    const matchesSeverity = !severityFilter ||
      (pocs.length > 0 && pocs.some(poc => poc.severity === severityFilter));

    return matchesSearch && matchesSeverity;
  });

  // 表格列定义
  const columns = [
    {
      title: '目标URL',
      dataIndex: 'url',
      key: 'url',
      width: 300,
      render: (url: string) => (
        <Tooltip title={url}>
          <a href={url} target="_blank" rel="noopener noreferrer">
            {url.length > 50 ? `${url.substring(0, 50)}...` : url}
          </a>
        </Tooltip>
      ),
    },
    {
      title: '匹配POC',
      key: 'poc_count',
      width: 120,
      render: (_: any, mapping: POCMapping) => {
        // 🔥 安全检查matched_pocs是否为数组
        const pocs = Array.isArray(mapping.matched_pocs) ? mapping.matched_pocs : [];
        const criticalCount = pocs.filter(poc => poc.severity === 'critical').length;
        const highCount = pocs.filter(poc => poc.severity === 'high').length;
        const mediumCount = pocs.filter(poc => poc.severity === 'medium').length;
        const totalCount = pocs.length;

        return (
          <Space size="small" wrap>
            <Badge count={totalCount} style={{ backgroundColor: '#1890ff' }} />
            {criticalCount > 0 && <Tag color="red">严重 {criticalCount}</Tag>}
            {highCount > 0 && <Tag color="orange">高危 {highCount}</Tag>}
            {mediumCount > 0 && <Tag color="yellow">中危 {mediumCount}</Tag>}
          </Space>
        );
      },
    },
    {
      title: '扫描状态',
      key: 'scan_status',
      width: 120,
      render: (_: any, mapping: POCMapping) => 
        getScanStatusTag(mapping.scan_status, mapping.scan_progress),
    },
    {
      title: '漏洞数量',
      dataIndex: 'vuln_count',
      key: 'vuln_count',
      width: 100,
      render: (count: number) => (
        <Badge 
          count={count || 0} 
          style={{ backgroundColor: count > 0 ? '#f50' : '#52c41a' }}
          showZero
        />
      ),
    },
    {
      title: '操作',
      key: 'actions',
      width: 250,
      render: (_: any, mapping: POCMapping) => (
        <Space>
          <Button
            type="primary"
            size="small"
            icon={<EyeOutlined />}
            onClick={() => viewMappingDetail(mapping)}
          >
            查看详情
          </Button>
          {mapping.scan_status === 'completed' && (
            <Button
              size="small"
              icon={<ReloadOutlined />}
              onClick={() => triggerPOCScan(mapping)}
            >
              重新扫描
            </Button>
          )}
        </Space>
      ),
    },
  ];


  // 🔥 处理POC选择
  const handlePOCSelect = (selectedRowKeys: React.Key[]) => {
    const pocIds = selectedRowKeys.map(key => Number(key));
    setSelectedPOCs(pocIds);
  };

  // 🔥 开始检测选中的POC
  const handleStartDetection = async (mapping: POCMapping) => {
    if (selectedPOCs.length === 0) {
      message.warning('请先选择要检测的POC');
      return;
    }
    
    try {
      message.loading('正在提交POC检测任务...', 0);
      
      const response = await apiService.poc.tasks.submit({
        task_name: `指纹POC检测 - ${mapping.url}`,
        target: mapping.url,
        poc_ids: selectedPOCs,
        scan_mode: 'batch',
        nuclei_tool_name: 'nuclei'
      });
      
      message.destroy();
      
      if (response.data?.success) {
        const taskId = response.data.data?.task_id;
        message.success(`POC检测任务已提交，任务ID: ${taskId || '未知'}`);
        // 🔥 修复：不跳转URL，而是触发事件切换到扫描结果标签页
        if (taskId) {
          const event = new CustomEvent('switchToScanResults', { 
            detail: { taskId } 
          });
          window.dispatchEvent(event);
        }
      } else {
        message.error(response.data?.message || '提交检测任务失败');
      }
    } catch (error) {
      message.destroy();
      console.error('提交POC检测任务失败:', error);
      message.error('提交检测任务失败');
    }
  };

  // POC详情表格列
  const pocColumns = [
    {
      title: 'POC名称',
      dataIndex: 'name',
      key: 'name',
      width: 300,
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
      title: 'ID',
      dataIndex: 'template_id',
      key: 'template_id',
      width: 200,
      render: (template_id: string) => (
        <Tag color="blue" style={{ fontFamily: 'monospace', fontSize: '12px' }}>
          {template_id}
        </Tag>
      ),
    },
    {
      title: '作者',
      dataIndex: 'author',
      key: 'author',
      width: 120,
    },
  ];

  // 🔥 移除自动加载所有指纹结果的逻辑
  // 现在只在用户点击POC扫描按钮时才加载特定的指纹数据

  return (
    <Card
      title={
        <Space>
          <LinkOutlined />
          指纹到POC映射
          <Badge count={mappings.length} style={{ backgroundColor: '#52c41a' }} />
        </Space>
      }
      extra={
        <Button
          icon={<ReloadOutlined />}
          onClick={fetchFingerprintToPOCMappings}
          loading={loading}
        >
          刷新映射
        </Button>
      }
      style={{ height: '100%', display: 'flex', flexDirection: 'column', overflow: 'hidden' }}
      styles={{ body: { flex: 1, display: 'flex', flexDirection: 'column', overflow: 'hidden' } }}
    >
      {/* 统计信息 */}
      <Row gutter={16} style={{ marginBottom: 16, flexShrink: 0 }}>
        <Col span={6}>
          <Statistic title="映射总数" value={stats.totalMappings} />
        </Col>
        <Col span={6}>
          <Statistic title="POC总数" value={stats.totalPOCs} />
        </Col>
        <Col span={6}>
          <Statistic title="高危POC" value={stats.highSeverityPOCs} />
        </Col>
        <Col span={6}>
          <Statistic title="已完成扫描" value={stats.completedScans} />
        </Col>
      </Row>

      {/* 搜索和过滤 */}
      <Row gutter={16} style={{ marginBottom: 16, flexShrink: 0 }}>
        <Col span={12}>
          <Search
            placeholder="搜索URL或POC名称"
            value={searchText}
            onChange={(e) => setSearchText(e.target.value)}
            prefix={<SearchOutlined />}
          />
        </Col>
        <Col span={6}>
          <Select
            placeholder="按严重性过滤"
            value={severityFilter}
            onChange={setSeverityFilter}
            allowClear
            style={{ width: '100%' }}
          >
            <Option value="critical">严重</Option>
            <Option value="high">高危</Option>
            <Option value="medium">中危</Option>
            <Option value="low">低危</Option>
            <Option value="info">信息</Option>
          </Select>
        </Col>
      </Row>

      {/* 映射表格 */}
      {mappings.length === 0 && !loading ? (
        <Alert
          message="暂无POC映射数据"
          description="请在指纹识别结果页面点击具体目标的 POC扫描 按钮，系统会为该目标分析匹配的POC"
          type="info"
          showIcon
        />
      ) : (
        <div style={{ flex: 1, overflow: 'hidden', display: 'flex', flexDirection: 'column' }}>
          <Table
            columns={columns}
            dataSource={filteredMappings}
            rowKey="fingerprint_result_id"
            loading={loading}
            size="small"
            className="yokan-flex-table"
            tableLayout="fixed"
            pagination={{
              defaultPageSize: 15,
              showSizeChanger: true,
              showQuickJumper: true,
              showTotal: (total) => `共 ${total} 个映射`,
            }}
          />
        </div>
      )}

      {/* 映射详情模态框 */}
      <Modal
        title={`映射详情 - ${selectedMapping?.url}`}
        open={detailModalVisible}
        onCancel={() => setDetailModalVisible(false)}
        width={1000}
        footer={[
          <Button key="close" onClick={() => setDetailModalVisible(false)}>
            关闭
          </Button>,
        ]}
      >
        {selectedMapping && (
          <div>
            <Descriptions bordered size="small" column={2}>
              <Descriptions.Item label="目标URL" span={2}>
                <a href={selectedMapping.url} target="_blank" rel="noopener noreferrer">
                  {selectedMapping.url}
                </a>
              </Descriptions.Item>
              <Descriptions.Item label="指纹数量">
                {Array.isArray(selectedMapping.fingerprints) ? selectedMapping.fingerprints.length : 0}
              </Descriptions.Item>
              <Descriptions.Item label="匹配POC数量">
                {Array.isArray(selectedMapping.matched_pocs) ? selectedMapping.matched_pocs.length : 0}
              </Descriptions.Item>
              <Descriptions.Item label="扫描状态">
                {getScanStatusTag(selectedMapping.scan_status, selectedMapping.scan_progress)}
              </Descriptions.Item>
              <Descriptions.Item label="发现漏洞">
                <Badge count={selectedMapping.vuln_count || 0} style={{ backgroundColor: '#f50' }} />
              </Descriptions.Item>
            </Descriptions>

            {/* 指纹信息 */}
            <div style={{ marginTop: 12 }}>
              <h4 style={{ margin: '0 0 8px 0', fontSize: '14px' }}>识别到的指纹:</h4>
              <Space wrap size="small">
                {(Array.isArray(selectedMapping.fingerprints) ? selectedMapping.fingerprints : []).map((fp, index) => {
                  // 🔥 安全获取指纹名称
                  let displayName = '';
                  if (typeof fp === 'string') {
                    displayName = fp;
                  } else if (fp && typeof fp === 'object') {
                    displayName = fp.name || fp.product || fp.title || JSON.stringify(fp);
                  } else {
                    displayName = String(fp || '未知指纹');
                  }
                  
                  return (
                    <Tag key={index} color="blue">
                      {displayName}
                    </Tag>
                  );
                })}
              </Space>
            </div>

            {/* POC列表 */}
            {selectedMapping.matched_pocs.length > 0 && (
              <div style={{ marginTop: 16 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
                  <h4 style={{ margin: 0, fontSize: '14px' }}>匹配的POC:</h4>
                  <Button
                    size="small"
                    type="primary"
                    icon={<PlayCircleOutlined />}
                    onClick={async () => {
                      await handleStartDetection(selectedMapping);
                      // 🔥 扫描提交成功后，关闭Modal并清空选择
                      setSelectedPOCs([]);
                      setDetailModalVisible(false);
                      setSelectedMapping(null);
                    }}
                    disabled={selectedPOCs.length === 0}
                  >
                    扫描选中POC ({selectedPOCs.length})
                  </Button>
                </div>
                <Table
                  columns={pocColumns}
                  dataSource={Array.isArray(selectedMapping.matched_pocs) ? selectedMapping.matched_pocs : []}
                  rowKey="id"
                  pagination={{
                    defaultPageSize: 100,
                    showSizeChanger: true,
                    pageSizeOptions: ['20', '50', '100', '200', '500'],
                    showTotal: (total) => `共 ${total} 个POC`,
                  }}
                  size="small"
                  scroll={{ y: 400 }}
                  rowSelection={{
                    type: 'checkbox',
                    selectedRowKeys: selectedPOCs,
                    onChange: handlePOCSelect,
                    getCheckboxProps: (record: POC) => ({
                      name: record.name,
                    }),
                  }}
                />
              </div>
            )}
          </div>
        )}
      </Modal>
    </Card>
  );
};

export default FingerprintToPOC;
