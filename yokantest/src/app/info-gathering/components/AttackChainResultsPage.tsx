'use client';

import React, { useState, useEffect } from 'react';
import {
  App,
  Card,
  Row,
  Col,
  Statistic,
  Table,
  Tag,
  Timeline,
  Tree,
  Tabs,
  Button,
  Space,
  Tooltip,
  Badge,
  Progress,
  Empty,
  Divider,
  Input,
  Select,
  Modal,
  Collapse
} from 'antd';
import {
  GlobalOutlined,
  ClusterOutlined,
  CloudServerOutlined,
  ApiOutlined,
  LinkOutlined,
  CheckCircleOutlined,
  BugOutlined,
  SafetyOutlined,
  ThunderboltOutlined,
  DownloadOutlined,
  SearchOutlined,
  FilterOutlined,
  EyeOutlined,
  BarChartOutlined,
  NodeIndexOutlined,
  FireOutlined,
  WarningOutlined,
  InfoCircleOutlined
} from '@ant-design/icons';
import type { ColumnsType } from 'antd/es/table';
import apiService from '@/app/api/apiService';
import { SiteScreenshotThumb } from '@/components/SiteScreenshotThumb';
import { resolveSiteScreenshotUrl } from '@/utils/siteScreenshot';
import { frontendConsole } from '@/utils/frontendDebug';

const { TabPane } = Tabs;
const { Panel } = Collapse;
const { Search } = Input;
const { Option } = Select;
const console = frontendConsole;

const resolveScreenshotUrl = resolveSiteScreenshotUrl;
const renderScreenshotCell = (record: any) => <SiteScreenshotThumb record={record} size={32} />;

const getFingerprintLabel = (fingerprint: any): string => {
  if (typeof fingerprint === 'string') return fingerprint;
  return fingerprint?.name || fingerprint?.product || fingerprint?.title || String(fingerprint || '');
};

const renderCompactTagList = (items: any[], color = 'purple') => {
  const labels = items.map(getFingerprintLabel).filter(Boolean);
  if (labels.length === 0) return '-';

  const visibleLabels = labels.slice(0, 2);
  const hiddenCount = labels.length - visibleLabels.length;

  return (
    <div className="fingerprint-inline-tags">
      {visibleLabels.map((label, index) => (
        <Tag key={`${label}-${index}`} color={color} title={label}>
          {label}
        </Tag>
      ))}
      {hiddenCount > 0 && (
        <Tooltip
          placement="topLeft"
          overlayStyle={{ maxWidth: 360 }}
          title={
            <div className="fingerprint-inline-tags-tooltip">
              {labels.map((label, index) => (
                <Tag key={`${label}-${index}`} color={color}>
                  {label}
                </Tag>
              ))}
            </div>
          }
        >
          <Tag color="default">+{hiddenCount}</Tag>
        </Tooltip>
      )}
    </div>
  );
};

// 数据类型定义
interface ExecutionResult {
  id: string;
  chain_id: number;
  chain_name: string;
  status: 'running' | 'completed' | 'failed';
  progress: number;
  created_at: string;
  completed_at?: string;
  data_pool: {
    [key: string]: any[];
  };
}

interface DataItem {
  value: string;
  type: string;
  source?: string;
  [key: string]: any;
}

interface AttackChainResultsPageProps {
  executionId: string;
  onClose?: () => void;
}

const AttackChainResultsPage: React.FC<AttackChainResultsPageProps> = ({
  executionId,
  onClose
}) => {
  const { message } = App.useApp();
  const [loading, setLoading] = useState(true);
  const [result, setResult] = useState<ExecutionResult | null>(null);
  const [activeTab, setActiveTab] = useState('overview');
  const [searchText, setSearchText] = useState('');
  const [filterType, setFilterType] = useState<string>('all');

  // 🔥 分页加载状态
  const [dataPool, setDataPool] = useState<{ [key: string]: any[] }>({});
  const [cursors, setCursors] = useState<{ [key: string]: number }>({});
  const [hasMore, setHasMore] = useState<{ [key: string]: boolean }>({});
  const [loadingData, setLoadingData] = useState<{ [key: string]: boolean }>({});

  // 🔥 实时同步：加载执行结果并持续轮询
  useEffect(() => {
    loadExecutionResult();

    // 无论状态如何，都先持续轮询（每2秒）
    const interval = setInterval(() => {
      loadExecutionResult();
    }, 2000);

    // 如果执行完成，10秒后停止轮询
    const stopTimer = setTimeout(() => {
      if (result?.status === 'completed' || result?.status === 'failed') {
        clearInterval(interval);
      }
    }, 10000);

    return () => {
      clearInterval(interval);
      clearTimeout(stopTimer);
    };
  }, [executionId]);

  const loadExecutionResult = async () => {
    try {
      const response = await apiService.executions.getStatus(executionId);
      const apiResponse = response.data;

      if (apiResponse.success && apiResponse.data) {
        const executionData = apiResponse.data;

        // 🔥 优先使用旧的 data_pool（兼容），如果为空则触发分页加载
        const legacyDataPool = executionData.results?.data_pool || executionData.data_pool;

        if (legacyDataPool && Object.keys(legacyDataPool).length > 0) {
          // 旧数据：直接使用
          setDataPool(legacyDataPool);
        } else {
          // 无旧数据，触发分页加载所有数据类型
          const dataTypes = ['domain', 'subdomain', 'ip', 'port', 'url', 'alive_url', 'fingerprint', 'vulnerability', 'url_derived'];
          dataTypes.forEach(type => loadDataType(type));
        }

        setResult({ ...executionData, data_pool: legacyDataPool || {} });
      } else {
        throw new Error(apiResponse.message || '加载失败');
      }
    } catch (error) {
      console.error('❌ 加载执行结果失败:', error);
      message.error('加载执行结果失败');
    } finally {
      setLoading(false);
    }
  };

  // 🔥 分页加载指定数据类型
  const loadDataType = async (dataType: string, append = false) => {
    if (loadingData[dataType]) return;

    setLoadingData({ ...loadingData, [dataType]: true });

    try {
      const cursor = append ? (cursors[dataType] || 0) : 0;
      const response = await apiService.executions.getResults(executionId, dataType, cursor, 100);

      if (response.success && response.data) {
        const { items, next_cursor, has_more } = response.data;

        setDataPool(prev => ({
          ...prev,
          [dataType]: append ? [...(prev[dataType] || []), ...items] : items
        }));
        setCursors(prev => ({ ...prev, [dataType]: next_cursor }));
        setHasMore(prev => ({ ...prev, [dataType]: has_more }));
      }
    } catch (error) {
      console.error(`加载 ${dataType} 失败:`, error);
    } finally {
      setLoadingData({ ...loadingData, [dataType]: false });
    }
  };

  // 统计数据
  const getStatistics = (): {
    domains: number;
    subdomains: number;
    ips: number;
    ports: number;
    urls: number;
    aliveUrls: number;
    fingerprints: number;
    vulnerabilities: number;
    urlDerived: number;
  } => {
    // 🔥 使用新的 dataPool 状态
    if (!dataPool || typeof dataPool !== 'object') {
      return {
        domains: 0,
        subdomains: 0,
        ips: 0,
        ports: 0,
        urls: 0,
        aliveUrls: 0,
        fingerprints: 0,
        vulnerabilities: 0,
        urlDerived: 0,
      };
    }

    return {
      domains: (dataPool.domain?.length || dataPool.domains?.length || 0),
      subdomains: (dataPool.subdomain_result?.length || dataPool.subdomains?.length || 0),
      ips: (dataPool.ip?.length || dataPool.ips?.length || 0),
      ports: (dataPool.port_scan_result?.length || dataPool.ports?.length || 0),
      urls: (dataPool.url?.length || dataPool.urls?.length || 0),
      aliveUrls: (dataPool.url_alive_result?.length || dataPool.alive_url?.length || dataPool.alive_urls?.length || 0),
      fingerprints: (dataPool.fingerprint_result?.length || dataPool.fingerprints?.length || 0),
      vulnerabilities: (dataPool.vulnerability_result?.length || dataPool.vulnerabilities?.length || 0),
      urlDerived: (dataPool.url_derived?.length || dataPool.url_derived_result?.length || 0),
    };
  };

  const stats = getStatistics();

  // 导出功能
  const handleExport = (format: 'json' | 'csv' | 'txt') => {
    if (!dataPool) return;

    let content = '';
    let filename = `attack_chain_${executionId}_${Date.now()}`;

    if (format === 'json') {
      content = JSON.stringify(dataPool, null, 2);
      filename += '.json';
    } else if (format === 'csv') {
      // 🔥 修复：按数据类型分别导出，每种类型有自己的列结构
      const csvSections: string[] = [];

      // 端口扫描结果
      const portResults = dataPool.port_scan_result || dataPool.ports || [];
      if (portResults.length > 0) {
        csvSections.push('=== 端口扫描结果 ===');
        csvSections.push('IP,端口,服务,版本,Banner');
        portResults.forEach((item: any) => {
          csvSections.push([
            `"${item.ip || ''}"`,
            item.port || '',
            `"${(item.service || '').replace(/"/g, '""')}"`,
            `"${(item.version || '').replace(/"/g, '""')}"`,
            `"${(item.banner || '').replace(/"/g, '""')}"`
          ].join(','));
        });
        csvSections.push('');
      }

      // 指纹识别结果
      const fingerprintResults = dataPool.fingerprint_result || dataPool.fingerprints || [];
      if (fingerprintResults.length > 0) {
        csvSections.push('=== 指纹识别结果 ===');
        csvSections.push('URL,标题,状态码,服务器,指纹,截图');
        fingerprintResults.forEach((item: any) => {
          const url = item.url || (item.ip && item.port ? `${item.ip}:${item.port}` : item.value || '');
          const fingerprints = Array.isArray(item.fingerprints)
            ? item.fingerprints.map((fp: any) => fp.name || fp).join('; ')
            : (item.service || '');
          csvSections.push([
            `"${url}"`,
            `"${(item.title || '').replace(/"/g, '""')}"`,
            item.status_code || '',
            `"${(item.server || item.service || '').replace(/"/g, '""')}"`,
            `"${fingerprints.replace(/"/g, '""')}"`,
            `"${resolveScreenshotUrl(item).replace(/"/g, '""')}"`
          ].join(','));
        });
        csvSections.push('');
      }

      // URL测活结果
      const aliveResults = dataPool.url_alive_result || dataPool.alive_url || dataPool.alive_urls || [];
      if (aliveResults.length > 0) {
        csvSections.push('=== URL测活结果 ===');
        csvSections.push('URL,状态码,来源,截图');
        aliveResults.forEach((item: any) => {
          csvSections.push([
            `"${(item.value || item.url || '').replace(/"/g, '""')}"`,
            item.status_code || item.statusCode || item.status || '',
            `"${(item.source || '初始输入').replace(/"/g, '""')}"`,
            `"${resolveScreenshotUrl(item).replace(/"/g, '""')}"`
          ].join(','));
        });
        csvSections.push('');
      }

      // 子域名结果
      const subdomainResults = dataPool.subdomain_result || dataPool.subdomains || [];
      if (subdomainResults.length > 0) {
        csvSections.push('=== 子域名结果 ===');
        csvSections.push('子域名,来源');
        subdomainResults.forEach((item: any) => {
          csvSections.push([
            `"${(item.value || item.subdomain || '').replace(/"/g, '""')}"`,
            `"${(item.source || '').replace(/"/g, '""')}"`
          ].join(','));
        });
        csvSections.push('');
      }

      // 漏洞结果
      const vulnResults = dataPool.vulnerability_result || dataPool.vulnerabilities || [];
      if (vulnResults.length > 0) {
        csvSections.push('=== 漏洞扫描结果 ===');
        csvSections.push('漏洞名称,严重程度,目标,描述');
        vulnResults.forEach((item: any) => {
          csvSections.push([
            `"${(item.name || '').replace(/"/g, '""')}"`,
            `"${(item.severity || '').replace(/"/g, '""')}"`,
            `"${(item.target || '').replace(/"/g, '""')}"`,
            `"${(item.description || '').replace(/"/g, '""')}"`
          ].join(','));
        });
        csvSections.push('');
      }

      // URL衍生结果
      const urlDerivedResults = dataPool.url_derived || dataPool.url_derived_result || [];
      if (urlDerivedResults.length > 0) {
        csvSections.push('=== URL衍生工具输出 ===');
        csvSections.push('工具,命令,输出');
        urlDerivedResults.forEach((item: any) => {
          csvSections.push([
            `"${(item.tool || item.source || '').replace(/"/g, '""')}"`,
            `"${(item.command || item.cmd || '').replace(/"/g, '""')}"`,
            `"${(item.output || item.value || '').replace(/"/g, '""').substring(0, 500)}"`
          ].join(','));
        });
        csvSections.push('');
      }

      // 其他通用数据
      const processedTypes = ['port_scan_result', 'ports', 'fingerprint_result', 'fingerprints',
        'url_alive_result', 'alive_url', 'alive_urls', 'subdomain_result', 'subdomains',
        'vulnerability_result', 'vulnerabilities', 'url_derived', 'url_derived_result'];

      Object.entries(dataPool).forEach(([type, items]) => {
        if (processedTypes.includes(type) || !Array.isArray(items) || items.length === 0) return;
        csvSections.push(`=== ${type} ===`);
        csvSections.push('数据,来源');
        (items as any[]).forEach((item: any) => {
          csvSections.push([
            `"${(item.value || JSON.stringify(item)).replace(/"/g, '""')}"`,
            `"${(item.source || '').replace(/"/g, '""')}"`
          ].join(','));
        });
        csvSections.push('');
      });

      content = '\ufeff' + csvSections.join('\n');
      filename += '.csv';
    } else {
      // TXT 格式
      Object.entries(dataPool).forEach(([type, items]) => {
        content += `\n=== ${type} (${(items || []).length}) ===\n`;
        (items || []).forEach((item: any) => {
          content += `${item.value || JSON.stringify(item)}\n`;
        });
      });
      filename += '.txt';
    }

    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
    message.success(`已导出为 ${format.toUpperCase()} 格式`);
  };

  // 渲染统计卡片
  const renderStatCard = (
    title: string,
    value: number,
    icon: React.ReactNode,
    color: string,
    type: string
  ) => (
    <Card
      hoverable
      onClick={() => setActiveTab(type)}
      style={{
        background: 'rgba(255, 255, 255, 0.05)',
        backdropFilter: 'blur(20px)',
        border: '1px solid rgba(255, 255, 255, 0.1)',
        borderRadius: '16px',
        cursor: 'pointer',
        transition: 'all 0.3s ease',
      }}
      styles={{ body: { padding: '20px' } }}
      className="stat-card"
    >
      <Space direction="vertical" size="small" style={{ width: '100%' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <span style={{ color: 'rgba(255, 255, 255, 0.65)', fontSize: '14px' }}>
            {title}
          </span>
          <div
            style={{
              width: '40px',
              height: '40px',
              borderRadius: '12px',
              background: `linear-gradient(135deg, ${color}40, ${color}20)`,
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              color: color,
              fontSize: '20px',
            }}
          >
            {icon}
          </div>
        </div>
        <div style={{ fontSize: '32px', fontWeight: 'bold', color: color }}>
          {value.toLocaleString()}
        </div>
      </Space>
    </Card>
  );

  // 渲染数据表格
  const renderDataTable = (dataType: string, title: string) => {
    // 🔥 FIX: 使用 dataPool 状态（而不是 result?.data_pool），确保分页和搜索数据源是响应式的
    let data = dataPool[dataType] || [];

    // 如果没找到数据，尝试其他可能的键名
    if (data.length === 0) {
      const alternativeKeys: { [key: string]: string[] } = {
        'url_alive_result': ['alive_url', 'alive_urls'],
        'subdomain_result': ['subdomains'],
        'port_scan_result': ['ports'],
        'fingerprint_result': ['fingerprints'],
        'vulnerability_result': ['vulnerabilities'],
      };

      const alternatives = alternativeKeys[dataType] || [];
      for (const altKey of alternatives) {
        if (dataPool[altKey] && dataPool[altKey].length > 0) {
          data = dataPool[altKey];
          break;
        }
      }
    }

    console.log(`📊 [渲染表格] ${title} (${dataType}): ${data.length} 条数据`);

    const columns: ColumnsType<any> = [
      {
        title: '序号',
        key: 'index',
        width: 60,
        render: (_, __, index) => index + 1,
      },
      {
        title: '数据',
        dataIndex: 'value',
        key: 'value',
        ellipsis: true,
        render: (text) => (
          <Tooltip title={text}>
            <span style={{ fontFamily: 'Monaco, monospace' }}>{text}</span>
          </Tooltip>
        ),
      },
      {
        title: '来源',
        dataIndex: 'source',
        key: 'source',
        width: 120,
        render: (source) => (
          <Tag color="blue">{source || '初始输入'}</Tag>
        ),
      },
      {
        title: '操作',
        key: 'action',
        width: 100,
        render: (_, record) => (
          <Space>
            <Button
              type="link"
              size="small"
              icon={<EyeOutlined />}
              onClick={() => {
                Modal.info({
                  title: '详细信息',
                  content: <pre>{JSON.stringify(record, null, 2)}</pre>,
                  width: 600,
                });
              }}
            >
              详情
            </Button>
          </Space>
        ),
      },
    ];

    return (
      <Card
        title={
          <Space>
            <span>{title}</span>
            <Badge count={data.length} style={{ backgroundColor: 'var(--success)' }} />
          </Space>
        }
        extra={
          <Space>
            <Search
              placeholder="搜索..."
              style={{ width: 200 }}
              onChange={(e) => setSearchText(e.target.value)}
            />
            <Button
              icon={<DownloadOutlined />}
              onClick={() => handleExport('json')}
            >
              导出
            </Button>
          </Space>
        }
        style={{
          background: 'rgba(255, 255, 255, 0.03)',
          backdropFilter: 'blur(10px)',
          border: '1px solid rgba(255, 255, 255, 0.08)',
          borderRadius: '12px',
        }}
      >
        <Table
          columns={columns}
          dataSource={data.filter((item: any) =>
            searchText ? item.value?.includes(searchText) : true
          )}
          rowKey={(record) => `${dataType}-${record.id || record.value || record.url || record.domain || JSON.stringify(record).slice(0, 80)}`}
          pagination={{
            defaultPageSize: 20,
            showSizeChanger: true,
            showTotal: (total) => `共 ${total} 条`,
          }}
          size="small"
        />
      </Card>
    );
  };

  // 🔥 渲染端口扫描结果（专用函数，显示IP、端口、服务、版本）
  const renderPortScanResults = () => {
    const pool = result?.data_pool || {};
    let data = dataPool.port_scan_result || dataPool.ports || [];
    console.log(`📊 [渲染端口扫描] 数据量: ${data.length}`);
    if (data.length > 0) {
      console.log(`📊 [渲染端口扫描] 示例数据:`, data[0]);
    }

    const columns: ColumnsType<any> = [
      {
        title: '序号',
        key: 'index',
        width: 60,
        render: (_, __, index) => index + 1,
      },
      {
        title: 'IP地址',
        dataIndex: 'ip',
        key: 'ip',
        width: 140,
        render: (ip, record) => (
          <Tooltip title={record.value || `${ip}:${record.port}`}>
            <span style={{ fontFamily: 'Monaco, monospace', color: 'var(--primary)' }}>{ip}</span>
          </Tooltip>
        ),
      },
      {
        title: '端口',
        dataIndex: 'port',
        key: 'port',
        width: 80,
        render: (port) => (
          <Tag color="orange">{port}</Tag>
        ),
      },
      {
        title: '服务',
        dataIndex: 'service',
        key: 'service',
        width: 120,
        render: (service) => (
          <Tag color={service && service !== 'Unknown' ? 'green' : 'default'}>
            {service || 'Unknown'}
          </Tag>
        ),
      },
      {
        title: '版本',
        dataIndex: 'version',
        key: 'version',
        ellipsis: true,
        render: (version) => (
          <span style={{ color: 'rgba(255, 255, 255, 0.65)' }}>
            {version || '-'}
          </span>
        ),
      },
      {
        title: 'Banner',
        dataIndex: 'banner',
        key: 'banner',
        ellipsis: true,
        width: 200,
        render: (banner) => (
          <Tooltip title={banner}>
            <span style={{ color: 'rgba(255, 255, 255, 0.5)', fontSize: '12px' }}>
              {banner ? (banner.length > 30 ? banner.substring(0, 30) + '...' : banner) : '-'}
            </span>
          </Tooltip>
        ),
      },
      {
        title: '操作',
        key: 'action',
        width: 80,
        render: (_, record) => (
          <Button
            type="link"
            size="small"
            icon={<EyeOutlined />}
            onClick={() => {
              Modal.info({
                title: '端口详情',
                content: <pre style={{ maxHeight: '400px', overflow: 'auto' }}>{JSON.stringify(record, null, 2)}</pre>,
                width: 600,
              });
            }}
          >
            详情
          </Button>
        ),
      },
    ];

    return (
      <Card
        title={
          <Space>
            <ApiOutlined />
            <span>端口扫描结果</span>
            <Badge count={data.length} style={{ backgroundColor: 'var(--warning)' }} />
          </Space>
        }
        extra={
          <Space>
            <Search
              placeholder="搜索IP或端口..."
              style={{ width: 200 }}
              onChange={(e) => setSearchText(e.target.value)}
            />
            <Button
              icon={<DownloadOutlined />}
              onClick={() => handleExport('json')}
            >
              导出
            </Button>
          </Space>
        }
        style={{
          background: 'rgba(255, 255, 255, 0.03)',
          backdropFilter: 'blur(10px)',
          border: '1px solid rgba(255, 255, 255, 0.08)',
          borderRadius: '12px',
        }}
      >
        <Table
          columns={columns}
          dataSource={data.filter((item: any) =>
            searchText
              ? (item.ip?.includes(searchText) || String(item.port)?.includes(searchText) || item.service?.includes(searchText))
              : true
          )}
          rowKey={(record) => `port-${record.ip || ''}-${record.port || ''}-${record.service || record.protocol || ''}`}
          pagination={{
            defaultPageSize: 20,
            showSizeChanger: true,
            showTotal: (total) => `共 ${total} 个开放端口`,
          }}
          size="small"
        />
      </Card>
    );
  };

  // 渲染指纹识别结果（统一显示所有指纹，URL列显示IP:PORT或URL）
  const renderFingerprintResults = () => {
    const pool = result?.data_pool || {};
    let data = dataPool.fingerprint_result || dataPool.fingerprints || [];
    console.log(`📊 [渲染指纹] 数据量: ${data.length}`);

    // 🔥 调试：打印所有数据
    if (data.length > 0) {
      console.log(`📊 [渲染指纹] 所有数据:`, data);
      data.forEach((item: any, idx: number) => {
        console.log(`📊 [渲染指纹] 数据[${idx}]:`, item);
      });
    }

    // 🔥 统一的指纹表格列 - URL列智能显示IP:PORT或URL
    const columns: ColumnsType<any> = [
      {
        title: 'URL',
        key: 'url',
        width: 200,
        render: (_, record) => {
          // 优先显示 URL，否则显示 IP:PORT
          const displayValue = record.url || (record.ip && record.port ? `${record.ip}:${record.port}` : record.value || '-');
          return (
            <Tooltip title={displayValue}>
              <span style={{ fontFamily: 'Monaco, monospace', color: 'var(--primary)' }}>
                {displayValue}
              </span>
            </Tooltip>
          );
        },
      },
      {
        title: 'Title',
        key: 'title',
        width: 130,
        ellipsis: true,
        render: (_, record) => {
          // Web指纹显示title，端口指纹显示version或banner
          return record.title || record.version || record.banner || '-';
        },
      },
      {
        title: '状态码',
        key: 'status',
        width: 72,
        render: (_, record) => {
          if (record.status_code) {
            return <Tag color="blue">{record.status_code}</Tag>;
          }
          if (record.status === 'open' || record.ip) {
            return <Tag color="green">开放</Tag>;
          }
          return '-';
        },
      },
      {
        title: '截图',
        key: 'screenshot',
        width: 48,
        align: 'center',
        render: (_, record) => renderScreenshotCell(record),
      },
      {
        title: '指纹',
        key: 'fingerprint',
        width: 180,
        render: (_, record) => {
          // 🔥 Web指纹显示fingerprints数组，端口指纹显示service（作为指纹）
          if (record.fingerprints && Array.isArray(record.fingerprints) && record.fingerprints.length > 0) {
            return renderCompactTagList(record.fingerprints, 'purple');
          }
          // 🔥 端口服务作为指纹显示（如 PostgreSQL、MSRPC、NetBIOS-SSN 等）
          if (record.service && record.service !== 'Unknown') {
            return <Tag color="purple">{record.service}</Tag>;
          }
          return '-';
        },
      },
      {
        title: '服务',
        key: 'service',
        width: 100,
        render: (_, record) => {
          // 端口指纹显示service，Web指纹显示server
          const service = record.service || record.server;
          if (service && service !== 'Unknown') {
            return <Tag color="cyan">{service}</Tag>;
          }
          return '-';
        },
      },
    ];

    return (
      <Card
        title={
          <Space>
            <SafetyOutlined />
            <span>指纹识别结果</span>
            <Badge count={data.length} style={{ backgroundColor: '#722ed1' }} />
          </Space>
        }
        style={{
          background: 'rgba(255, 255, 255, 0.03)',
          backdropFilter: 'blur(10px)',
          border: '1px solid rgba(255, 255, 255, 0.08)',
          borderRadius: '12px',
        }}
      >
        <Table
          columns={columns}
          dataSource={data}
          rowKey={(record) => `fp-${record.id || record.ip || record.url || ''}-${record.port || record.name || record.title || ''}`}
          pagination={{ defaultPageSize: 20, showSizeChanger: true, showTotal: (total) => `共 ${total} 条` }}
          size="small"
          className="site-screenshot-fixed-table"
        />

        {/* 如果没有任何指纹数据 */}
        {data.length === 0 && (
          <Empty description="暂无指纹识别结果" />
        )}
      </Card>
    );
  };

  // 渲染漏洞结果
  const renderVulnerabilityResults = () => {
    const pool = result?.data_pool || {};
    let data = dataPool.vulnerability_result || dataPool.vulnerabilities || [];
    console.log(`📊 [渲染漏洞] 数据量: ${data.length}`);

    const columns: ColumnsType<any> = [
      {
        title: '漏洞名称',
        dataIndex: 'name',
        key: 'name',
      },
      {
        title: '严重程度',
        dataIndex: 'severity',
        key: 'severity',
        width: 100,
        render: (severity) => {
          const colorMap: any = {
            critical: 'red',
            high: 'orange',
            medium: 'gold',
            low: 'blue',
          };
          return <Tag color={colorMap[severity] || 'default'}>{severity?.toUpperCase()}</Tag>;
        },
      },
      {
        title: '目标',
        dataIndex: 'target',
        key: 'target',
        ellipsis: true,
      },
      {
        title: '描述',
        dataIndex: 'description',
        key: 'description',
        ellipsis: true,
      },
    ];

    return (
      <Card
        title={
          <Space>
            <BugOutlined />
            <span>漏洞扫描结果</span>
            <Badge count={data.length} style={{ backgroundColor: 'var(--danger)' }} />
          </Space>
        }
        style={{
          background: 'rgba(255, 255, 255, 0.03)',
          backdropFilter: 'blur(10px)',
          border: '1px solid rgba(255, 255, 255, 0.08)',
          borderRadius: '12px',
        }}
      >
        <Table
          columns={columns}
          dataSource={data}
          rowKey={(record) => `vuln-${record.id || record.url || record.target || record.name || JSON.stringify(record).slice(0, 80)}`}
          pagination={{ defaultPageSize: 10, showSizeChanger: true }}
          size="small"
        />
      </Card>
    );
  };

  // 🔥 渲染 URL 测活结果（URL和状态码在同一行）
  const renderUrlAliveResults = () => {
    const pool = result?.data_pool || {};
    let data = dataPool.url_alive_result || dataPool.alive_url || dataPool.alive_urls || [];
    console.log(`📊 [渲染URL测活] 数据量: ${data.length}`);

    const columns: ColumnsType<any> = [
      {
        title: '序号',
        key: 'index',
        width: 60,
        render: (_, __, index) => index + 1,
      },
      {
        title: 'URL',
        dataIndex: 'value',
        key: 'value',
        render: (text, record) => {
          const url = text || record.url || '';
          return (
            <Tooltip title={url}>
              <span style={{ fontFamily: 'Monaco, monospace', color: 'var(--primary)' }}>{url}</span>
            </Tooltip>
          );
        },
      },
      {
        title: '状态码',
        key: 'status',
        width: 72,
        render: (_, record) => {
          const statusCode = record.status_code || record.statusCode || record.status || '';
          if (!statusCode) return '-';

          let color = 'default';
          if (statusCode >= 200 && statusCode < 300) color = 'success';
          else if (statusCode >= 300 && statusCode < 400) color = 'processing';
          else if (statusCode >= 400 && statusCode < 500) color = 'warning';
          else if (statusCode >= 500) color = 'error';

          return <Tag color={color}>{statusCode}</Tag>;
        },
      },
      {
        title: '截图',
        key: 'screenshot',
        width: 48,
        align: 'center',
        render: (_, record) => renderScreenshotCell(record),
      },
      {
        title: '来源',
        dataIndex: 'source',
        key: 'source',
        width: 100,
        render: (source) => (
          <Tag color="blue">{source || '初始输入'}</Tag>
        ),
      },
    ];

    return (
      <Card
        title={
          <Space>
            <CheckCircleOutlined />
            <span>URL 存活检测结果</span>
            <Badge count={data.length} style={{ backgroundColor: 'var(--success)' }} />
          </Space>
        }
        extra={
          <Space>
            <Search
              placeholder="搜索URL..."
              style={{ width: 200 }}
              onChange={(e) => setSearchText(e.target.value)}
            />
            <Button
              icon={<DownloadOutlined />}
              onClick={() => handleExport('json')}
            >
              导出
            </Button>
          </Space>
        }
        style={{
          background: 'rgba(255, 255, 255, 0.03)',
          backdropFilter: 'blur(10px)',
          border: '1px solid rgba(255, 255, 255, 0.08)',
          borderRadius: '12px',
        }}
      >
        <Table
          columns={columns}
          dataSource={data.filter((item: any) =>
            searchText ? (item.value?.includes(searchText) || item.url?.includes(searchText)) : true
          )}
          rowKey={(record) => `alive-${record.id || record.value || record.url || record.ip || ''}`}
          pagination={{
            defaultPageSize: 20,
            showSizeChanger: true,
            showTotal: (total) => `共 ${total} 条`,
          }}
          size="small"
          className="site-screenshot-fixed-table"
        />
      </Card>
    );
  };

  // URL衍生工具输出模态框状态
  const [terminalModalVisible, setTerminalModalVisible] = useState(false);
  const [selectedToolOutput, setSelectedToolOutput] = useState<{
    toolName: string;
    items: any[];
  } | null>(null);

  // 终端输出着色函数（模拟 ANSI 颜色）
  const colorizeOutput = (text: string) => {
    if (!text) return <span className="terminal-no-output">(无输出)</span>;

    // 按行处理，应用不同的着色规则
    const lines = text.split('\n');
    return lines.map((line, idx) => {
      let color = '#c9d1d9'; // 默认灰白色
      let fontWeight: 'normal' | 'bold' = 'normal';

      // 错误信息 - 红色
      if (/error|fail|fatal|exception|denied|refused/i.test(line)) {
        color = '#f85149';
      }
      // 警告信息 - 黄色
      else if (/warn|warning|caution/i.test(line)) {
        color = '#d29922';
      }
      // 成功信息 - 绿色
      else if (/success|ok|done|complete|found|passed/i.test(line)) {
        color = '#00d4ff';
      }
      // URL/链接 - 青色
      else if (/https?:\/\/|www\./i.test(line)) {
        color = '#00d4ff';
      }
      // IP地址 - 紫色
      else if (/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/.test(line)) {
        color = '#a371f7';
      }
      // 命令提示符 - 主题色加粗
      else if (/^[\$#>]/.test(line.trim()) || /^\[.*\]/.test(line)) {
        color = 'var(--primary)';
        fontWeight = 'bold';
      }
      // 分隔线 - 暗灰色
      else if (/^[-=]{3,}$/.test(line.trim())) {
        color = '#484f58';
      }
      // 数字/端口 - 橙色
      else if (/:\d+/.test(line) || /port\s*\d+/i.test(line)) {
        color = '#f0883e';
      }

      return (
        <div key={idx} style={{ color, fontWeight, minHeight: '18px' }}>
          {line || ' '}
        </div>
      );
    });
  };

  // 渲染 URL 衍生工具结果（工具列表 + 点击弹出模态框）
  const renderUrlDerivedResults = () => {
    const pool = result?.data_pool || {};
    let data = dataPool.url_derived || dataPool.url_derived_result || [];
    console.log(`📊 [渲染URL衍生] 数据量: ${data.length}`);

    // 按工具名称分组
    const groupedByTool: { [toolName: string]: any[] } = {};
    data.forEach((item: any) => {
      const toolName = item.tool || item.source || '外部工具';
      if (!groupedByTool[toolName]) {
        groupedByTool[toolName] = [];
      }
      groupedByTool[toolName].push(item);
    });

    const toolNames = Object.keys(groupedByTool);

    // 打开工具输出模态框
    const openToolModal = (toolName: string) => {
      setSelectedToolOutput({
        toolName,
        items: groupedByTool[toolName],
      });
      setTerminalModalVisible(true);
    };

    // 获取工具输出内容
    const getToolOutput = (items: any[]) => {
      return items.map((item: any) => {
        if (item.output) return item.output;
        if (item.command_output) return item.command_output;
        if (item.raw_output) return item.raw_output;
        if (item.value) return item.value;
        return JSON.stringify(item, null, 2);
      }).join('\n');
    };

    return (
      <>
        <Card
          title={
            <Space>
              <ThunderboltOutlined style={{ color: 'var(--primary)' }} />
              <span style={{ color: '#e6e6e6' }}>URL衍生工具输出</span>
              <Badge count={toolNames.length} style={{ backgroundColor: 'var(--primary)' }} />
            </Space>
          }
          style={{
            background: '#0a0a0a',
            border: '1px solid #1e1e1e',
            borderRadius: '8px',
          }}
          styles={{
            header: {
              background: '#0f0f0f',
              borderBottom: '1px solid #1e1e1e',
            },
            body: { padding: '0' },
          }}
        >
          {toolNames.length === 0 ? (
            <Empty
              description={<span style={{ color: '#6e7681' }}>暂无外部工具输出</span>}
              style={{ padding: '40px 0' }}
            />
          ) : (
            <div style={{ maxHeight: '400px', overflow: 'auto' }}>
              {toolNames.map((toolName, index) => {
                const items = groupedByTool[toolName];
                const command = items[0]?.command || items[0]?.cmd || '';
                const executionTime = items[0]?.execution_time || items[0]?.duration || '';
                const exitCode = items[0]?.exit_code ?? items[0]?.exitCode ?? '';

                return (
                  <div
                    key={toolName}
                    onClick={() => openToolModal(toolName)}
                    style={{
                      padding: '12px 16px',
                      borderBottom: index < toolNames.length - 1 ? '1px solid #1e1e1e' : 'none',
                      cursor: 'pointer',
                      transition: 'all 0.2s ease',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                    }}
                    onMouseEnter={(e) => {
                      e.currentTarget.style.background = '#141414';
                    }}
                    onMouseLeave={(e) => {
                      e.currentTarget.style.background = 'transparent';
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
                      <div
                        style={{
                          width: '32px',
                          height: '32px',
                          borderRadius: '6px',
                          background: 'linear-gradient(135deg, #00d4ff20, #00d4ff10)',
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'center',
                          border: '1px solid #00d4ff30',
                        }}
                      >
                        <ThunderboltOutlined style={{ color: 'var(--primary)', fontSize: '14px' }} />
                      </div>
                      <div>
                        <div style={{ color: '#e6e6e6', fontSize: '14px', fontWeight: 500 }}>
                          {toolName}
                        </div>
                        {command && (
                          <div style={{
                            color: '#6e7681',
                            fontSize: '12px',
                            fontFamily: 'Consolas, Monaco, monospace',
                            maxWidth: '400px',
                            overflow: 'hidden',
                            textOverflow: 'ellipsis',
                            whiteSpace: 'nowrap',
                          }}>
                            $ {command}
                          </div>
                        )}
                      </div>
                    </div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                      {executionTime && (
                        <Tag className="terminal-tag">
                          {typeof executionTime === 'number' ? `${executionTime.toFixed(1)}s` : executionTime}
                        </Tag>
                      )}
                      {exitCode !== '' && (
                        <Tag color={exitCode === 0 ? 'success' : 'error'}>
                          Exit: {exitCode}
                        </Tag>
                      )}
                      <Tag style={{ background: '#00d4ff20', border: '1px solid #00d4ff40', color: '#00d4ff' }}>
                        {items.length} 条
                      </Tag>
                      <EyeOutlined style={{ color: '#6e7681', fontSize: '14px' }} />
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </Card>

        {/* 终端输出模态框 */}
        <Modal
          title={
            <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
              {/* 终端窗口按钮 */}
              <div style={{ display: 'flex', gap: '6px' }}>
                <div style={{ width: '12px', height: '12px', borderRadius: '50%', background: '#ff5f56' }} />
                <div style={{ width: '12px', height: '12px', borderRadius: '50%', background: '#ffbd2e' }} />
                <div style={{ width: '12px', height: '12px', borderRadius: '50%', background: '#27ca40' }} />
              </div>
              <span style={{ color: '#e6e6e6', marginLeft: '8px' }}>
                {selectedToolOutput?.toolName || '工具输出'}
              </span>
              {selectedToolOutput && (
                <Tag style={{ background: '#00d4ff20', border: '1px solid #00d4ff40', color: '#00d4ff' }}>
                  {selectedToolOutput.items.length} 条输出
                </Tag>
              )}
            </div>
          }
          open={terminalModalVisible}
          onCancel={() => setTerminalModalVisible(false)}
          footer={
            <div style={{ display: 'flex', justifyContent: 'space-between' }}>
              <Button
                icon={<DownloadOutlined />}
                onClick={() => {
                  if (selectedToolOutput) {
                    const output = getToolOutput(selectedToolOutput.items);
                    const blob = new Blob([output], { type: 'text/plain' });
                    const url = URL.createObjectURL(blob);
                    const a = document.createElement('a');
                    a.href = url;
                    a.download = `${selectedToolOutput.toolName}_output_${Date.now()}.txt`;
                    a.click();
                    URL.revokeObjectURL(url);
                    message.success(`已导出 ${selectedToolOutput.toolName} 输出`);
                  }
                }}
                className="terminal-btn"
              >
                导出输出
              </Button>
              <Button onClick={() => setTerminalModalVisible(false)}>
                关闭
              </Button>
            </div>
          }
          width={900}
          styles={{
            mask: { background: 'rgba(0, 0, 0, 0.8)' },
            content: { background: '#0a0a0a', border: '1px solid #1e1e1e', borderRadius: '8px' },
            header: { background: '#0f0f0f', borderBottom: '1px solid #1e1e1e', padding: '12px 16px' },
            body: { padding: 0 },
            footer: { background: '#0f0f0f', borderTop: '1px solid #1e1e1e', padding: '12px 16px' },
          }}
        >
          {selectedToolOutput && (
            <div>
              {/* 命令显示区 */}
              {selectedToolOutput.items[0]?.command && (
                <div
                  style={{
                    background: '#0f0f0f',
                    padding: '10px 16px',
                    borderBottom: '1px solid #1e1e1e',
                    fontFamily: 'Consolas, Monaco, "Courier New", monospace',
                    fontSize: '13px',
                  }}
                >
                  <span className="terminal-prompt" style={{ fontWeight: 'bold' }}>$</span>
                  <span style={{ color: '#e6e6e6', marginLeft: '8px' }}>
                    {selectedToolOutput.items[0].command}
                  </span>
                </div>
              )}

              {/* 终端输出区 */}
              <div
                style={{
                  background: '#0a0a0a',
                  padding: '16px',
                  maxHeight: '60vh',
                  overflow: 'auto',
                  fontFamily: 'Consolas, Monaco, "Courier New", monospace',
                  fontSize: '12px',
                  lineHeight: '1.7',
                }}
              >
                {colorizeOutput(getToolOutput(selectedToolOutput.items))}
              </div>
            </div>
          )}
        </Modal>
      </>
    );
  };

  if (loading) {
    return (
      <div style={{
        display: 'flex',
        justifyContent: 'center',
        alignItems: 'center',
        height: '100vh',
        background: 'linear-gradient(135deg, #667eea 0%, #764ba2 100%)'
      }}>
        <Card style={{
          background: 'rgba(255, 255, 255, 0.1)',
          backdropFilter: 'blur(20px)',
          border: 'none'
        }}>
          <Space direction="vertical" align="center">
            <Progress type="circle" percent={result?.progress || 0} />
            <span style={{ color: '#fff' }}>加载执行结果...</span>
          </Space>
        </Card>
      </div>
    );
  }

  if (!result) {
    return <Empty description="未找到执行结果" />;
  }

  return (
    <div style={{
      minHeight: '100vh',
      background: 'linear-gradient(135deg, #667eea 0%, #764ba2 100%)',
      padding: '24px',
      paddingBottom: '80px', /* 🔥 FIX: 底部留出空间防止黑屏遮挡 */
      overflowY: 'auto',    /* 🔥 FIX: 确保内容可滚动 */
    }}>
      {/* 头部信息 */}
      <Card
        style={{
          background: 'rgba(255, 255, 255, 0.08)',
          backdropFilter: 'blur(20px)',
          border: '1px solid rgba(255, 255, 255, 0.15)',
          borderRadius: '20px',
          marginBottom: '24px',
        }}
        styles={{ body: { padding: '24px' } }}
      >
        <Row justify="space-between" align="middle">
          <Col>
            <Space direction="vertical" size="small">
              <h1 style={{
                margin: 0,
                color: '#fff',
                fontSize: '28px',
                fontWeight: 'bold'
              }}>
                {result.chain_name}
              </h1>
              <Space>
                <Tag color={result.status === 'completed' ? 'success' : 'processing'}>
                  {result.status === 'completed' ? '已完成' : '执行中'}
                </Tag>
                <span style={{ color: 'rgba(255, 255, 255, 0.65)' }}>
                  执行ID: {executionId}
                </span>
              </Space>
            </Space>
          </Col>
          <Col>
            <Space>
              <Button
                type="primary"
                icon={<DownloadOutlined />}
                onClick={() => handleExport('json')}
              >
                导出 JSON
              </Button>
              <Button
                icon={<DownloadOutlined />}
                onClick={() => handleExport('csv')}
              >
                导出 CSV
              </Button>
              {onClose && (
                <Button onClick={onClose}>
                  关闭
                </Button>
              )}
            </Space>
          </Col>
        </Row>
        {result.status === 'running' && (
          <Progress
            percent={result.progress}
            status="active"
            style={{ marginTop: '16px' }}
          />
        )}
      </Card>

      {/* 统计卡片 */}
      <Row gutter={[16, 16]} style={{ marginBottom: '24px' }}>
        <Col xs={24} sm={12} md={8} lg={6}>
          {renderStatCard('域名', stats.domains, <GlobalOutlined />, '#1890ff', 'domain')}
        </Col>
        <Col xs={24} sm={12} md={8} lg={6}>
          {renderStatCard('子域名', stats.subdomains, <ClusterOutlined />, '#52c41a', 'subdomain')}
        </Col>
        <Col xs={24} sm={12} md={8} lg={6}>
          {renderStatCard('IP 地址', stats.ips, <CloudServerOutlined />, '#722ed1', 'ip')}
        </Col>
        <Col xs={24} sm={12} md={8} lg={6}>
          {renderStatCard('开放端口', stats.ports, <ApiOutlined />, '#fa8c16', 'port')}
        </Col>
        <Col xs={24} sm={12} md={8} lg={6}>
          {renderStatCard('URL', stats.urls, <LinkOutlined />, '#13c2c2', 'url')}
        </Col>
        <Col xs={24} sm={12} md={8} lg={6}>
          {renderStatCard('存活 URL', stats.aliveUrls, <CheckCircleOutlined />, '#52c41a', 'alive')}
        </Col>
        <Col xs={24} sm={12} md={8} lg={6}>
          {renderStatCard('指纹识别', stats.fingerprints, <SafetyOutlined />, '#eb2f96', 'fingerprint')}
        </Col>
        <Col xs={24} sm={12} md={8} lg={6}>
          {renderStatCard('漏洞发现', stats.vulnerabilities, <BugOutlined />, '#f5222d', 'vulnerability')}
        </Col>
        <Col xs={24} sm={12} md={8} lg={6}>
          {renderStatCard('外部工具', stats.urlDerived, <ThunderboltOutlined />, '#13c2c2', 'url_derived')}
        </Col>
      </Row>

      {/* 详细数据展示 */}
      <Tabs
        activeKey={activeTab}
        onChange={setActiveTab}
        type="card"
        size="large"
        style={{
          background: 'rgba(255, 255, 255, 0.05)',
          backdropFilter: 'blur(20px)',
          border: '1px solid rgba(255, 255, 255, 0.1)',
          borderRadius: '16px',
          padding: '16px',
        }}
      >
        <TabPane tab="概览" key="overview">
          <Row gutter={[16, 16]}>
            <Col span={24}>
              {renderFingerprintResults()}
            </Col>
            <Col span={24}>
              {renderVulnerabilityResults()}
            </Col>
            <Col span={24}>
              {renderUrlDerivedResults()}
            </Col>
          </Row>
        </TabPane>
        <TabPane tab="域名" key="domain">
          {renderDataTable('domain', '域名列表')}
        </TabPane>
        <TabPane tab="子域名" key="subdomain">
          {renderDataTable('subdomain_result', '子域名列表')}
        </TabPane>
        <TabPane tab="IP 地址" key="ip">
          {renderDataTable('ip', 'IP 地址列表')}
        </TabPane>
        <TabPane tab="端口" key="port">
          {renderPortScanResults()}
        </TabPane>
        <TabPane tab="URL" key="url">
          {renderDataTable('url', 'URL 列表')}
        </TabPane>
        <TabPane tab="存活检测" key="alive">
          {renderUrlAliveResults()}
        </TabPane>
        <TabPane tab="指纹识别" key="fingerprint">
          {renderFingerprintResults()}
        </TabPane>
        <TabPane tab="漏洞扫描" key="vulnerability">
          {renderVulnerabilityResults()}
        </TabPane>
        <TabPane tab="URL 衍生" key="url_derived">
          {renderUrlDerivedResults()}
        </TabPane>
      </Tabs>

      <style jsx global>{`
        .stat-card:hover {
          transform: translateY(-4px);
          box-shadow: 0 12px 24px rgba(0, 0, 0, 0.3);
        }

        .ant-card {
          color: rgba(255, 255, 255, 0.85);
        }

        .ant-table {
          background: transparent !important;
        }

        .ant-table-thead > tr > th {
          background: rgba(255, 255, 255, 0.08) !important;
          color: rgba(255, 255, 255, 0.85) !important;
          border-bottom: 1px solid rgba(255, 255, 255, 0.1) !important;
        }

        .ant-table-tbody > tr > td {
          border-bottom: 1px solid rgba(255, 255, 255, 0.05) !important;
          color: rgba(255, 255, 255, 0.75) !important;
        }

        .ant-table-tbody > tr:hover > td {
          background: rgba(255, 255, 255, 0.05) !important;
        }

        .ant-tabs-tab {
          color: rgba(255, 255, 255, 0.65) !important;
        }

        .ant-tabs-tab-active {
          color: #fff !important;
        }

        /* 🔥 FIX: 分页按钮样式 — 确保按钮可见且可点击 */
        .ant-pagination {
          margin-top: 16px !important;
        }
        .ant-pagination .ant-pagination-item,
        .ant-pagination .ant-pagination-prev,
        .ant-pagination .ant-pagination-next,
        .ant-pagination .ant-pagination-jump-prev,
        .ant-pagination .ant-pagination-jump-next {
          background: rgba(255, 255, 255, 0.08) !important;
          border: 1px solid rgba(255, 255, 255, 0.2) !important;
          border-radius: 6px !important;
          min-width: 32px !important;
          height: 32px !important;
          line-height: 32px !important;
          pointer-events: auto !important;
          cursor: pointer !important;
          position: relative !important;
          z-index: 10 !important;
        }
        .ant-pagination .ant-pagination-item a,
        .ant-pagination .ant-pagination-prev a,
        .ant-pagination .ant-pagination-next a,
        .ant-pagination .ant-pagination-prev button,
        .ant-pagination .ant-pagination-next button {
          color: rgba(255, 255, 255, 0.75) !important;
          pointer-events: auto !important;
          cursor: pointer !important;
        }
        .ant-pagination .ant-pagination-item-active {
          background: rgba(24, 144, 255, 0.3) !important;
          border-color: #1890ff !important;
        }
        .ant-pagination .ant-pagination-item-active a {
          color: #1890ff !important;
        }
        .ant-pagination .ant-pagination-item:hover,
        .ant-pagination .ant-pagination-prev:hover,
        .ant-pagination .ant-pagination-next:hover {
          border-color: #1890ff !important;
        }
        .ant-pagination .ant-pagination-item:hover a,
        .ant-pagination .ant-pagination-prev:hover a,
        .ant-pagination .ant-pagination-next:hover a {
          color: #1890ff !important;
        }
        .ant-pagination .ant-pagination-disabled,
        .ant-pagination .ant-pagination-disabled:hover {
          opacity: 0.4 !important;
          cursor: not-allowed !important;
        }
        .ant-pagination .ant-pagination-options {
          pointer-events: auto !important;
        }
        .ant-pagination .ant-select-selector {
          background: rgba(255, 255, 255, 0.08) !important;
          border: 1px solid rgba(255, 255, 255, 0.2) !important;
          color: rgba(255, 255, 255, 0.75) !important;
        }
        .ant-pagination .ant-pagination-total-text {
          color: rgba(255, 255, 255, 0.65) !important;
        }

        .ant-collapse {
          background: transparent !important;
          border: none !important;
        }

        .ant-collapse-item {
          border: 1px solid rgba(255, 255, 255, 0.1) !important;
          margin-bottom: 8px;
          border-radius: 8px;
          overflow: hidden;
        }

        .ant-collapse-header {
          background: rgba(255, 255, 255, 0.05) !important;
          color: rgba(255, 255, 255, 0.85) !important;
        }

        .ant-collapse-content {
          background: rgba(0, 0, 0, 0.2) !important;
          border-top: 1px solid rgba(255, 255, 255, 0.1) !important;
        }

        /* 🔥 FIX: 确保 Table 容器不被裁剪 */
        .ant-table-wrapper {
          overflow: visible !important;
        }
        .ant-table-pagination {
          pointer-events: auto !important;
          position: relative !important;
          z-index: 10 !important;
        }
      `}</style>
    </div>
  );
};

export default AttackChainResultsPage;
