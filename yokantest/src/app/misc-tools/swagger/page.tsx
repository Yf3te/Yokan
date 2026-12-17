'use client';

import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  App,
  AutoComplete,
  Button,
  Input,
  Modal,
  Popover,
  Tag,
  Tooltip,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import {
  ReloadOutlined,
  PlayCircleOutlined,
  SwapOutlined,
  SearchOutlined,
  CheckCircleOutlined,
  CloseCircleOutlined,
  DeleteOutlined,
  SettingOutlined,
} from '@ant-design/icons';
import { useRouter } from 'next/navigation';
import apiService, { SwaggerCollection, SwaggerEndpoint } from '../../api/apiService';
import { useToolState, usePersistentStateEx } from '@/hooks/usePersistentState';
import { useGlobalRequest } from '@/hooks/useGlobalRequest';
import { MiscConfigButton, MiscResultsWorkspace } from '@/components/layout/MiscResultsWorkspace';
import YokanVirtualTable from '@/components/YokanVirtualTable';
import { tableContainerStyle } from '@/app/projects/[id]/settlement/views/shared';
import { summarizeSwaggerEndpoints } from './swaggerPageModel';

// 默认请求头
const DEFAULT_HEADERS = `User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36
Accept: */*
Connection: close`;

const methodColorMap: Record<string, string> = {
  GET: '#49aa19',
  POST: '#1668dc',
  PUT: '#d89614',
  DELETE: '#dc4446',
  PATCH: '#642ab5',
  HEAD: '#13a8a8',
  OPTIONS: '#2f54eb',
};

const methodOptions = [
  { label: 'GET', value: 'GET' },
  { label: 'POST', value: 'POST' },
  { label: 'PUT', value: 'PUT' },
  { label: 'DELETE', value: 'DELETE' },
  { label: 'HEAD', value: 'HEAD' },
  { label: 'PATCH', value: 'PATCH' },
  { label: 'OPTIONS', value: 'OPTIONS' },
];

const DEFAULT_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'HEAD', 'OPTIONS'];

const compareText = (a?: string | null, b?: string | null) =>
  String(a ?? '').localeCompare(String(b ?? ''), 'zh-CN', {
    numeric: true,
    sensitivity: 'base',
  });

const compareNumber = (a?: number | null, b?: number | null) => (a ?? 0) - (b ?? 0);

const normalizeRemarkSortValue = (remark?: string | null) =>
  remark && remark !== '未测' ? remark : '';

export default function SwaggerTesterPage() {
  const { message } = App.useApp();
  const router = useRouter();

  // 使用 useToolState 持久化配置
  const { state: cfg, updateField: updateCfg } = useToolState<{
    swaggerUrl: string;
    baseUrl: string;
    projectName: string;
    threadCount: number;
    timeout: number;
    customHeaders: string;
  }>('swagger', {
    swaggerUrl: '',
    baseUrl: '',
    projectName: '',
    threadCount: 10,
    timeout: 10,
    customHeaders: DEFAULT_HEADERS,
  }, { driver: 'indexeddb', debounceMs: 800, compress: true });

  const {
    swaggerUrl = '',
    baseUrl = '',
    projectName = '',
    threadCount = 10,
    timeout = 10,
    customHeaders = DEFAULT_HEADERS,
  } = cfg;

  const setSwaggerUrl = (v: string) => updateCfg('swaggerUrl', v);
  const setBaseUrl = (v: string) => updateCfg('baseUrl', v);
  const [projectNameError, setProjectNameError] = useState('');
  const projectNameRef = useRef<any>(null);

  const setProjectName = (v: string) => {
    updateCfg('projectName', v);
    if (v.trim()) setProjectNameError('');
  };
  const setThreadCount = (v: number) => updateCfg('threadCount', v);
  const setTimeout = (v: number) => updateCfg('timeout', v);
  const setCustomHeaders = (v: string) => updateCfg('customHeaders', v);

  const [collection, setCollection] = usePersistentStateEx<SwaggerCollection | null>(
    'misc-tool-result-swagger-collection', null,
    { driver: 'indexeddb', debounceMs: 500, compress: true }
  );
  const [endpoints, setEndpoints] = usePersistentStateEx<SwaggerEndpoint[]>(
    'misc-tool-result-swagger-endpoints', [],
    { driver: 'indexeddb', debounceMs: 500, compress: true }
  );
  const { loading: swaggerLoading, fire: fireSwagger, setCallbacks: setSwaggerCallbacks } = useGlobalRequest('swagger-import');
  const { loading: testingGlobal, fire: fireTest, setCallbacks: setSwaggerTestCallbacks } = useGlobalRequest('swagger-test');
  const [loading, setLoading] = useState(false);
  const testing = testingGlobal || swaggerLoading;
  const [selectedEndpointIds, setSelectedEndpointIds] = useState<number[]>([]);
  const [projectOptions, setProjectOptions] = useState<{ value: string }[]>([]);

  // 配置选项
  const [statusFilter, setStatusFilter] = useState('');
  const [selectedMethods, setSelectedMethods] = useState<string[]>(DEFAULT_METHODS);
  const [endpointSearch, setEndpointSearch] = useState('');

  // 参数筛选
  const [allParams, setAllParams] = useState<string[]>([]);
  const [selectedParams, setSelectedParams] = useState<string[]>([]);
  const [paramSearchText, setParamSearchText] = useState('');

  // 自定义请求头弹窗
  const [headersModalVisible, setHeadersModalVisible] = useState(false);

  // 🔥 加载项目历史记录（从localStorage + API）
  useEffect(() => {
    const loadProjects = async () => {
      try {
        // 1. 从localStorage加载历史记录
        const savedProjects = typeof window !== 'undefined'
          ? JSON.parse(localStorage.getItem('swagger_project_history') || '[]')
          : [];
        
        // 2. 从API加载项目列表
        const res = await apiService.infoGathering.swagger.listCollections();
        const apiProjects: any[] = [];
        if (res?.success && res.data?.items) {
          const items = res.data.items as any[];
          const uniqueProjects = new Map<string, any>();
          items.forEach((item: any) => {
            if (item.title && !uniqueProjects.has(item.title)) {
              uniqueProjects.set(item.title, {
                value: item.title,
                source_url: item.source_url || '',
                base_url: item.base_url || '',
                id: item.id,
              });
            }
          });
          apiProjects.push(...Array.from(uniqueProjects.values()));
        }
        
        // 3. 合并历史记录和API数据（历史记录优先）
        const mergedProjects = new Map<string, any>();
        savedProjects.forEach((p: any) => {
          if (p.value) mergedProjects.set(p.value, p);
        });
        apiProjects.forEach((p: any) => {
          if (!mergedProjects.has(p.value)) {
            mergedProjects.set(p.value, p);
          }
        });
        
        setProjectOptions(Array.from(mergedProjects.values()));
      } catch (err) {
        console.error('Failed to load projects:', err);
      }
    };
    loadProjects();
  }, []);

  // 处理项目选择变化 - 切换到对应项目的数据
  const handleProjectSelect = async (value: string) => {
    setProjectName(value);

    // 查找选中的项目
    const selectedProject = projectOptions.find(p => p.value === value) as any;
    if (selectedProject && selectedProject.id) {
      // 更新 URL 和 BaseURL
      if (selectedProject.source_url) {
        setSwaggerUrl(selectedProject.source_url);
      }
      if (selectedProject.base_url) {
        setBaseUrl(selectedProject.base_url);
      }
      // 加载该项目的接口数据
      await loadEndpoints(selectedProject.id);
    }
  };

  // 响应参数历史
  const [responseParams, setResponseParams] = useState<string[]>([]);

  // 加载响应参数历史
  useEffect(() => {
    const loadResponseParams = async () => {
      if (!collection) {
        setResponseParams([]);
        return;
      }
      try {
        const res = await apiService.infoGathering.swagger.getParamHistory(collection.id);
        if (res?.success && res.data?.params) {
          const paramNames = res.data.params.map((p: any) => p.param_name).filter(Boolean);
          setResponseParams(paramNames);
        }
      } catch (err) {
        console.error('Failed to load response params:', err);
      }
    };
    loadResponseParams();
  }, [collection]);

  // 从所有端点中提取参数（包括请求参数和响应参数）
  useEffect(() => {
    const paramsSet = new Set<string>();
    // 请求参数
    endpoints.forEach(ep => {
      if (ep.parameters && Array.isArray(ep.parameters)) {
        ep.parameters.forEach((p) => {
          if (p.name) paramsSet.add(p.name);
        });
      }
    });
    // 响应参数（来自参数历史）
    responseParams.forEach(p => paramsSet.add(p));
    setAllParams(Array.from(paramsSet).sort());
  }, [endpoints, responseParams]);

  const filteredEndpoints = useMemo(() => {
    let result = endpoints;

    // 按方法筛选
    if (selectedMethods.length > 0) {
      result = result.filter((ep) => selectedMethods.includes(ep.method?.toUpperCase() || ''));
    }

    // 按状态码筛选
    if (statusFilter) {
      const codes = statusFilter.split(',').map(s => s.trim()).filter(Boolean);
      if (codes.length > 0) {
        result = result.filter((ep) => codes.includes(String(ep.last_status)));
      }
    }

    // 按关键词筛选
    const keyword = endpointSearch.trim().toLowerCase();
    if (keyword) {
      result = result.filter((ep) => (
        [ep.path, ep.full_url, ep.summary, ep.method, ep.remark === '未测' ? '' : ep.remark]
          .some((field) => String(field || '').toLowerCase().includes(keyword))
      ));
    }

    // 按参数筛选
    if (selectedParams.length > 0) {
      result = result.filter((ep) => {
        if (!ep.parameters || !Array.isArray(ep.parameters)) return false;
        const paramNames = ep.parameters.map((p) => p.name);
        return selectedParams.some(sp => paramNames.includes(sp));
      });
    }
    
    return result;
  }, [endpoints, endpointSearch, selectedMethods, statusFilter, selectedParams]);

  const filteredParams = useMemo(
    () => allParams.filter((param) => param.toLowerCase().includes(paramSearchText.toLowerCase())),
    [allParams, paramSearchText]
  );
  const endpointStats = useMemo(
    () => summarizeSwaggerEndpoints(endpoints, filteredEndpoints),
    [endpoints, filteredEndpoints]
  );

  const loadEndpoints = async (targetCollectionId?: number) => {
    setLoading(true);
    try {
      const params = targetCollectionId ? { collection_id: targetCollectionId } : undefined;
      const res = await apiService.infoGathering.swagger.listEndpoints(params);
      if (res?.success) {
        const payload = res.data || {};
        setCollection(payload.collection || null);
        setEndpoints(payload.endpoints || []);
        setSelectedEndpointIds([]);
      } else {
        message.warning(res?.message || '加载接口列表失败');
      }
    } catch (err) {
      console.error(err);
      message.error('加载 swagger 接口失败');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadEndpoints();
  }, []);

  // 页面获得焦点时刷新数据（从重发包页面返回时）
  useEffect(() => {
    const handleFocus = () => {
      if (collection) {
        loadEndpoints(collection.id);
      }
    };
    window.addEventListener('focus', handleFocus);
    return () => {
      window.removeEventListener('focus', handleFocus);
    };
  }, [collection]);

  const normalizeSwaggerURL = (value: string) => {
    const raw = value.trim();
    if (!raw) return '';
    if (/^https?:\/\//i.test(raw)) return raw;
    return `http://${raw}`;
  };

  const buildProjectHistory = (name: string, sourceUrl: string, sourceBaseUrl: string, collectionId?: number) => ({
    value: name,
    source_url: sourceUrl,
    base_url: sourceBaseUrl,
    id: collectionId,
  });

  const upsertProjectHistory = (item: { value: string; source_url: string; base_url: string; id?: number }) => {
    if (!item.value.trim()) return;
    setProjectOptions(prev => {
      const existingIndex = prev.findIndex((p: any) => p.value === item.value);
      if (existingIndex >= 0) {
        const updated = [...prev];
        updated[existingIndex] = item;
        return updated;
      }
      return [...prev, item];
    });
    if (typeof window !== 'undefined') {
      const savedProjects = JSON.parse(localStorage.getItem('swagger_project_history') || '[]');
      const updatedProjects = savedProjects.filter((p: any) => p.value !== item.value);
      updatedProjects.unshift(item);
      localStorage.setItem('swagger_project_history', JSON.stringify(updatedProjects.slice(0, 50)));
    }
  };

  const formatSwaggerImportError = (err: any, fallback = '导入 swagger 失败') => {
    const data = err?.response?.data || err;
    const detail = data?.error || data?.message || err?.message || fallback;
    if (typeof detail !== 'string') return fallback;
    if (/EOF|connection reset|unexpected end of file|TLS|timeout|超时|提前关闭/i.test(detail)) {
      return `Swagger 文档获取失败：${detail}。可尝试确认 HTTPS/SNI、重定向后的地址是否可访问，或在“请求头”里补充站点需要的 Cookie/认证头。`;
    }
    return detail.startsWith('Swagger') || detail.startsWith('获取') ? detail : `Swagger 导入失败：${detail}`;
  };

  const applySwaggerImportSuccess = useCallback((payload: any) => {
    const res = payload?.response ?? payload;
    const contextProjectName = payload?.projectName ?? projectName.trim();
    const contextSwaggerUrl = payload?.swaggerUrl ?? normalizeSwaggerURL(swaggerUrl);
    const contextBaseUrl = payload?.baseUrl ?? baseUrl.trim();

    if (res?.success) {
      const data = res.data || {};
      const nextEndpoints = data.endpoints || [];
      setCollection(data.collection || null);
      setEndpoints(nextEndpoints);
      setSelectedEndpointIds([]);
      setSelectedParams([]);
      const newCollection = data.collection;
      message.success({
        content: `导入并测试完成：${nextEndpoints.length || newCollection?.total_endpoints || 0} 个接口`,
        key: 'swagger-import',
      });
      if (newCollection) {
        upsertProjectHistory(buildProjectHistory(contextProjectName, contextSwaggerUrl, contextBaseUrl, newCollection.id));
      }
    } else {
      message.error({ content: formatSwaggerImportError(res, '导入失败'), key: 'swagger-import', duration: 6 });
    }
  }, [
    baseUrl,
    buildProjectHistory,
    formatSwaggerImportError,
    message,
    normalizeSwaggerURL,
    projectName,
    setCollection,
    setEndpoints,
    swaggerUrl,
    upsertProjectHistory,
  ]);

  const applySwaggerImportError = useCallback((err: any) => {
    const errText = formatSwaggerImportError(err);
    message.error({ content: errText, key: 'swagger-import', duration: 6 });
  }, [formatSwaggerImportError, message]);

  const applySwaggerTestSuccess = useCallback(async (payload: any) => {
    const res = payload?.response ?? payload;
    const targetCollectionId = payload?.collectionId ?? collection?.id ?? res?.data?.collection_id ?? res?.collection_id;
    const testedCount =
      res?.data?.endpoints?.length ||
      payload?.selectedCount ||
      selectedEndpointIds.length ||
      payload?.endpointCount ||
      endpoints.length;

    if (res?.success) {
      message.success({ content: `重测完成：${testedCount} 个接口`, key: 'swagger-test' });
      if (Array.isArray(res?.data?.endpoints) && res.data.endpoints.length > 0) {
        setEndpoints(res.data.endpoints);
      }
      if (targetCollectionId) {
        await loadEndpoints(targetCollectionId);
      }
      const contextProjectName = payload?.projectName ?? projectName.trim();
      if (contextProjectName && !projectOptions.find(p => p.value === contextProjectName)) {
        setProjectOptions(prev => [...prev, { value: contextProjectName }]);
      }
    } else {
      message.error({ content: res?.message || res?.error || '测试失败', key: 'swagger-test' });
    }
  }, [
    collection?.id,
    endpoints.length,
    loadEndpoints,
    message,
    projectName,
    projectOptions,
    selectedEndpointIds.length,
    setEndpoints,
  ]);

  const applySwaggerTestError = useCallback((err: any) => {
    const errText = err?.response?.data?.message || err?.response?.data?.error || err?.message || '测试失败';
    message.error({ content: errText, key: 'swagger-test' });
  }, [message]);

  useEffect(() => {
    setSwaggerCallbacks(applySwaggerImportSuccess, applySwaggerImportError);
  }, [applySwaggerImportError, applySwaggerImportSuccess, setSwaggerCallbacks]);

  useEffect(() => {
    setSwaggerTestCallbacks(applySwaggerTestSuccess, applySwaggerTestError);
  }, [applySwaggerTestError, applySwaggerTestSuccess, setSwaggerTestCallbacks]);

  // 导入并自动测试
  const handleImportAndTest = () => {
    const currentProjectName = projectName.trim();
    if (!currentProjectName) {
      const text = '请先填写项目名称';
      setProjectNameError(text);
      projectNameRef.current?.focus?.();
      message.warning({ content: text, key: 'swagger-import-validate', duration: 3 });
      return;
    }

    const normalizedSwaggerUrl = normalizeSwaggerURL(swaggerUrl);
    if (!normalizedSwaggerUrl) { message.warning('请输入 Swagger 地址'); return; }
    if (normalizedSwaggerUrl !== swaggerUrl.trim()) {
      setSwaggerUrl(normalizedSwaggerUrl);
    }

    let finalBaseUrl = baseUrl.trim();
    if (!finalBaseUrl) {
      try {
        const url = new URL(normalizedSwaggerUrl);
        finalBaseUrl = `${url.protocol}//${url.host}`;
        setBaseUrl(finalBaseUrl);
      } catch (e) { message.warning('无法从 Swagger 地址提取基础 URL，请手动填写'); return; }
    }
    message.loading({ content: '正在导入 Swagger 文档...', key: 'swagger-import', duration: 0 });
    fireSwagger(
      async () => ({
        response: await apiService.infoGathering.swagger.import({
          swagger_url: normalizedSwaggerUrl,
          base_url: finalBaseUrl || undefined,
          auto_test: true,
          thread_count: threadCount,
          timeout: timeout,
          enable_sensitive_detect: true,
          project_name: currentProjectName,
          custom_headers: customHeaders.trim() || undefined,
        }),
        projectName: currentProjectName,
        swaggerUrl: normalizedSwaggerUrl,
        baseUrl: finalBaseUrl,
      }),
      applySwaggerImportSuccess,
      applySwaggerImportError,
    );
  };

  const handleCheck = () => {
    if (!collection) { message.warning('请先导入 swagger'); return; }
    const payload: any = {
      collection_id: collection.id,
      thread_count: threadCount,
      timeout: timeout,
      enable_sensitive_detect: true,
    };
    if (selectedEndpointIds.length > 0) payload.endpoint_ids = selectedEndpointIds;
    if (baseUrl.trim()) payload.base_url = baseUrl.trim();
    if (projectName.trim()) payload.project_name = projectName.trim();
    if (customHeaders.trim()) payload.custom_headers = customHeaders.trim();

    message.loading({ content: '正在重测接口...', key: 'swagger-test', duration: 0 });

    fireTest(
      async () => ({
        response: await apiService.infoGathering.swagger.autoTest(payload),
        collectionId: collection.id,
        selectedCount: selectedEndpointIds.length,
        endpointCount: endpoints.length,
        projectName: projectName.trim(),
      }),
      applySwaggerTestSuccess,
      applySwaggerTestError,
    );
  };

  const handleDeleteCollection = async () => {
    if (!collection) {
      message.warning('当前没有项目可删除');
      return;
    }

    Modal.confirm({
      title: '删除项目',
      content: `确定删除项目“${collection.title}”及其全部接口数据？`,
      okText: '删除',
      cancelText: '取消',
      okButtonProps: { danger: true },
      centered: true,
      onOk: async () => {
        try {
          const res = await apiService.infoGathering.swagger.deleteCollection(collection.id);
          if (res?.success) {
            message.success('项目删除成功');
            setCollection(null);
            setEndpoints([]);
            setSelectedEndpointIds([]);
            setSelectedParams([]);
            setParamSearchText('');
            setProjectName('');

            const projectsRes = await apiService.infoGathering.swagger.listCollections();
            if (projectsRes?.success && projectsRes.data?.items) {
              const uniqueProjects = new Set<string>();
              projectsRes.data.items.forEach((item: any) => {
                if (item.title) uniqueProjects.add(item.title);
              });
              setProjectOptions(Array.from(uniqueProjects).map((p) => ({ value: p })));
            }
          } else {
            message.error(res?.message || '删除项目失败');
          }
        } catch (err) {
          console.error(err);
          message.error('删除项目失败');
        }
      },
    });
  };

  const handleReset = () => {
    setSelectedMethods(DEFAULT_METHODS);
    setStatusFilter('');
    setSelectedParams([]);
    setParamSearchText('');
    setEndpointSearch('');
  };

  const handleMethodToggle = (method: string) => {
    setSelectedMethods((prev) =>
      prev.includes(method) ? prev.filter((item) => item !== method) : [...prev, method]
    );
  };
  
  // 切换参数选择
  const toggleParam = (param: string) => {
    setSelectedParams(prev => 
      prev.includes(param) 
        ? prev.filter(p => p !== param)
        : [...prev, param]
    );
  };

  const columns: ColumnsType<SwaggerEndpoint> = [
    {
      title: '接口',
      key: 'endpoint',
      width: 300,
      sorter: (a, b) =>
        compareText(a.method, b.method) ||
        compareText(a.path, b.path) ||
        compareText(a.full_url, b.full_url),
      render: (_: any, record: SwaggerEndpoint) => (
        <Tooltip title={record.full_url}>
          <div className="swagger-result-endpoint-cell">
            <div className="swagger-result-endpoint-head">
              <Tag
                className="swagger-method-tag"
                style={{
                  background: methodColorMap[record.method?.toUpperCase()] || '#666',
                }}
              >
                {record.method?.toUpperCase() || '-'}
              </Tag>
              <a
                href={record.full_url}
                target="_blank"
                rel="noreferrer"
                className="swagger-link swagger-cell-text"
              >
                {record.path}
              </a>
            </div>
            <span className="swagger-endpoint-subtext">{record.full_url}</span>
          </div>
        </Tooltip>
      ),
    },
    {
      title: '状态',
      key: 'state',
      width: 148,
      sorter: (a, b) =>
        compareNumber(a.last_status, b.last_status) ||
        compareNumber(a.last_latency_ms, b.last_latency_ms) ||
        compareNumber(a.last_response_length, b.last_response_length),
      render: (_: any, record: SwaggerEndpoint) => {
        const statusClass =
          !record.last_status
            ? 'swagger-muted'
            : record.last_status >= 200 && record.last_status < 300
              ? 'status-success'
              : record.last_status >= 400
                ? 'status-error'
                : 'status-warning';

        return (
          <div className="swagger-result-state-cell">
            <span className="swagger-result-state-line">
              {record.tested ? (
                <CheckCircleOutlined style={{ color: 'var(--success)', fontSize: 12 }} />
              ) : (
                <CloseCircleOutlined className="swagger-muted" style={{ fontSize: 12 }} />
              )}
              <span className={statusClass}>
                {record.last_status ? record.last_status : '未测'}
              </span>
            </span>
            <span className="swagger-endpoint-subtext">
              {record.last_latency_ms ? `${record.last_latency_ms}ms` : '耗时 -'} · 长度{' '}
              {record.last_response_length || 0}
            </span>
          </div>
        );
      },
    },
    {
      title: '摘要',
      key: 'summary',
      width: 188,
      sorter: (a, b) =>
        compareText(a.summary, b.summary) ||
        compareNumber(a.parameters?.length, b.parameters?.length),
      render: (_: any, record: SwaggerEndpoint) => (
        <div className="swagger-endpoint-cell swagger-summary-cell">
          <span className="swagger-muted swagger-cell-text swagger-summary-text">
            {record.summary || '未填写摘要'}
          </span>
          <span className="swagger-endpoint-subtext">
            {record.parameters?.length ? `参数 ${record.parameters.length}` : '无参数'}
          </span>
        </div>
      ),
    },
    {
      title: '备注',
      dataIndex: 'remark',
      width: 160,
      sorter: (a, b) =>
        compareText(normalizeRemarkSortValue(a.remark), normalizeRemarkSortValue(b.remark)),
      render: (remark: string, record: SwaggerEndpoint) => (
        <Input.TextArea
          defaultValue={remark === '未测' ? '' : remark}
          placeholder="添加备注"
          autoSize={{ minRows: 1, maxRows: 3 }}
          className="swagger-remark-input swagger-cell-text"
          onBlur={async (e) => {
            const newRemark = e.target.value.trim();
            try {
              const res = await apiService.infoGathering.swagger.updateEndpoint(record.id, {
                remark: newRemark || '未测',
              });
              if (res?.success) {
                // 只更新备注字段，不修改其他字段（特别是 tested 状态）
                setEndpoints(prev => prev.map(ep =>
                  ep.id === record.id ? { ...ep, remark: newRemark || '未测' } : ep
                ));
              } else {
                message.error(res?.message || '保存备注失败');
              }
            } catch (err) {
              console.error(err);
              message.error('保存备注失败');
            }
          }}
        />
      ),
    },
    {
      title: '操作',
      width: 56,
      render: (_: any, record: SwaggerEndpoint) => (
        <Button
          type="link"
          size="small"
          icon={<SwapOutlined style={{ fontSize: 11 }} />}
          onClick={() => router.push(`/misc-tools/swagger/repeater/${record.id}`)}
          className="swagger-action-link"
        >
          重发
        </Button>
      ),
    },
  ];
  const hasActiveFilters = Boolean(
    endpointSearch.trim() || statusFilter.trim() || selectedParams.length || paramSearchText.trim()
  );
  const hasParamPool = filteredParams.length > 0 || selectedParams.length > 0;
  const paramTriggerLabel = selectedParams.length > 0
    ? `${selectedParams.length}/${filteredParams.length || selectedParams.length}`
    : `${filteredParams.length}`;
  const paramPopoverContent = (
    <div className="swagger-param-popover">
      <div className="swagger-param-popover-toolbar">
        <Input
          placeholder="参数关键字"
          value={paramSearchText}
          onChange={(e) => setParamSearchText(e.target.value)}
          size="small"
          prefix={<SearchOutlined style={{ fontSize: 10 }} className="swagger-muted" />}
          allowClear
          className="misc-plain-input swagger-toolbar-param-search"
        />
        {selectedParams.length > 0 ? (
          <Button size="small" onClick={() => setSelectedParams([])} className="swagger-flat-btn misc-fileleak-button">
            清空
          </Button>
        ) : null}
      </div>
      <div className="swagger-param-popover-pool">
        {filteredParams.length > 0 ? (
          filteredParams.map((param) => (
            <Tag
              key={param}
              className={selectedParams.includes(param) ? 'swagger-tag-active' : 'swagger-tag'}
              style={{ cursor: 'pointer', fontSize: 10, margin: 0, border: 'none' }}
              onClick={() => toggleParam(param)}
            >
              {param}
              {selectedParams.includes(param) ? (
                <CheckCircleOutlined style={{ marginLeft: 4, fontSize: 9 }} />
              ) : null}
            </Tag>
          ))
        ) : (
          <div className="swagger-param-popover-empty">暂无参数</div>
        )}
      </div>
    </div>
  );

  return (
    <>
    <MiscResultsWorkspace
      title="Swagger 验证"
      configTitle="Swagger 配置"
      configWidth={620}
      config={
        <div className="misc-config-panel swagger-config-panel">
          <div className="swagger-minimal-toolbar">
            <div className="swagger-minimal-row">
              <div className="swagger-field-group swagger-minimal-mini">
                <span className="swagger-field-label">线程</span>
                <Input
                  value={threadCount}
                  onChange={(e) => {
                    const val = e.target.value;
                    if (val === '') {
                      setThreadCount('' as any);
                      return;
                    }
                    const num = parseInt(val, 10);
                    if (!isNaN(num)) setThreadCount(num);
                  }}
                  onBlur={(e) => {
                    const val = parseInt(e.target.value, 10);
                    if (isNaN(val) || val <= 0) setThreadCount(10);
                    else setThreadCount(Math.min(100, Math.max(1, val)));
                  }}
                  size="small"
                  placeholder="10"
                  className="misc-plain-input"
                />
              </div>
              <div className="swagger-field-group swagger-minimal-mini">
                <span className="swagger-field-label">超时</span>
                <Input
                  value={timeout}
                  onChange={(e) => {
                    const val = e.target.value;
                    if (val === '') {
                      setTimeout('' as any);
                      return;
                    }
                    const num = parseInt(val, 10);
                    if (!isNaN(num)) setTimeout(num);
                  }}
                  onBlur={(e) => {
                    const val = parseInt(e.target.value, 10);
                    if (isNaN(val) || val <= 0) setTimeout(10);
                    else setTimeout(Math.min(120, Math.max(1, val)));
                  }}
                  size="small"
                  placeholder="10s"
                  className="misc-plain-input"
                />
              </div>
            </div>
            <div className="swagger-minimal-row swagger-minimal-row--dense">
              <div className="swagger-field-group swagger-minimal-search">
                <span className="swagger-field-label">过滤</span>
                <Input
                  placeholder="路径 / 摘要 / 备注"
                  value={endpointSearch}
                  onChange={(e) => setEndpointSearch(e.target.value)}
                  size="small"
                  allowClear
                  prefix={<SearchOutlined style={{ fontSize: 10 }} className="swagger-muted" />}
                  className="misc-plain-input"
                />
              </div>
              <div className="swagger-field-group swagger-minimal-status">
                <span className="swagger-field-label">状态</span>
                <Input
                  placeholder="200,201"
                  value={statusFilter}
                  onChange={(e) => setStatusFilter(e.target.value)}
                  size="small"
                  className="misc-plain-input"
                />
              </div>
              <div className="swagger-field-group swagger-minimal-param">
                <Popover
                  content={paramPopoverContent}
                  trigger="click"
                  placement="bottomLeft"
                  overlayClassName="swagger-param-popover-overlay"
                >
                  <Button
                    size="small"
                    className="swagger-flat-btn swagger-param-trigger misc-fileleak-button"
                    disabled={!hasParamPool}
                  >
                    参数 {paramTriggerLabel}
                  </Button>
                </Popover>
              </div>
              <div className="swagger-field-group swagger-minimal-methods">
                <span className="swagger-field-label">方法</span>
                <div className="swagger-method-toggle-bar">
                  {methodOptions.map((option) => {
                    const active = selectedMethods.includes(option.value);
                    return (
                      <button
                        key={option.value}
                        type="button"
                        onClick={() => handleMethodToggle(option.value)}
                        className={active ? 'swagger-method-toggle active' : 'swagger-method-toggle'}
                      >
                        {option.label}
                      </button>
                    );
                  })}
                </div>
              </div>
              {hasActiveFilters ? (
                <div className="swagger-field-group swagger-field-group--actions swagger-minimal-actions">
                  <Button size="small" onClick={handleReset} className="swagger-flat-btn misc-fileleak-button">
                    重置过滤
                  </Button>
                </div>
              ) : null}
            </div>
          </div>
        </div>
      }
      className="swagger-workbench swagger-minimal-shell"
    >
          <div className="misc-primary-toolbar swagger-primary-toolbar">
            <div className="misc-primary-target swagger-primary-target-grid">
              <div className={`swagger-field-group ${projectNameError ? 'has-error' : ''}`}>
                <span className="swagger-field-label">项目</span>
                <AutoComplete
                  ref={projectNameRef}
                  value={projectName}
                  onChange={setProjectName}
                  onSelect={(value) => { void handleProjectSelect(value); }}
                  options={projectOptions}
                  placeholder="项目名称"
                  size="small"
                  filterOption={(inputValue, option) =>
                    option?.value.toUpperCase().indexOf(inputValue.toUpperCase()) !== -1
                  }
                  allowClear
                  showSearch
                  defaultActiveFirstOption={false}
                  notFoundContent="暂无项目"
                  status={projectNameError ? 'error' : (!projectName.trim() ? 'warning' : undefined)}
                  className="misc-plain-select"
                />
              </div>
              <div className="swagger-field-group">
                <span className="swagger-field-label">Swagger</span>
                <Input
                  placeholder="Swagger 文档地址"
                  value={swaggerUrl}
                  onChange={(e) => setSwaggerUrl(e.target.value)}
                  size="small"
                  prefix={<SearchOutlined className="swagger-muted" style={{ fontSize: 10 }} />}
                  status={!swaggerUrl.trim() ? 'warning' : undefined}
                  className="misc-plain-input"
                />
              </div>
              <div className="swagger-field-group">
                <span className="swagger-field-label">Base URL</span>
                <Input
                  placeholder="扫描 Base URL"
                  value={baseUrl}
                  onChange={(e) => setBaseUrl(e.target.value)}
                  size="small"
                  className="misc-plain-input"
                />
              </div>
            </div>
            <div className="misc-primary-actions">
              <Button icon={<PlayCircleOutlined style={{ fontSize: 11 }} />} size="small" loading={testing} onClick={handleImportAndTest} className="swagger-primary-btn misc-fileleak-button">导入</Button>
              <Button size="small" icon={<CheckCircleOutlined style={{ fontSize: 11 }} />} onClick={handleCheck} disabled={!collection || testing} className="swagger-flat-btn misc-fileleak-button">重测</Button>
              <Button icon={<ReloadOutlined style={{ fontSize: 11 }} />} size="small" onClick={() => loadEndpoints(collection?.id)} className="swagger-flat-btn misc-fileleak-button">刷新</Button>
              <Button size="small" icon={<SettingOutlined style={{ fontSize: 11 }} />} onClick={() => setHeadersModalVisible(true)} className="swagger-flat-btn misc-fileleak-button">请求头</Button>
              <MiscConfigButton className="swagger-flat-btn" />
              {hasActiveFilters ? <Button size="small" onClick={handleReset} className="swagger-flat-btn misc-fileleak-button">重置</Button> : null}
              {collection ? (
                <Button size="small" icon={<DeleteOutlined style={{ fontSize: 11 }} />} onClick={handleDeleteCollection} className="swagger-danger-btn">删除</Button>
              ) : null}
            </div>
          </div>
          <div className="swagger-results-pane">
            <div style={tableContainerStyle} className="app-table-pane-body">
              <YokanVirtualTable
                size="small"
                rowKey="id"
                loading={loading}
                dataSource={filteredEndpoints}
                columns={columns}
                className="swagger-table"
                pagination={{
                  defaultPageSize: 100,
                  size: 'small',
                  showSizeChanger: true,
                  pageSizeOptions: ['50', '100', '200', '500'],
                  showTotal: (total) => (
                    <span className="swagger-muted swagger-cell-text">共 {total} 条</span>
                  ),
                }}
                rowSelection={{
                  columnWidth: 36,
                  selectedRowKeys: selectedEndpointIds,
                  onChange: (keys) => setSelectedEndpointIds(keys as number[]),
                }}
                tableLayout="fixed"
                style={{ fontSize: 11 }}
              />
            </div>
          </div>
      </MiscResultsWorkspace>

      <Modal
        title="自定义请求头"
        open={headersModalVisible}
        onCancel={() => setHeadersModalVisible(false)}
        onOk={() => setHeadersModalVisible(false)}
        width={500}
        okText="保存"
        cancelText="取消"
        centered
      >
        <div className="app-modal-note">
          编辑“导入并测”与“重测”发包时使用的请求头。每行一个，格式 `Header-Name: value`。
        </div>
        <Input.TextArea
          value={customHeaders}
          onChange={(e) => setCustomHeaders(e.target.value)}
          rows={8}
          className="swagger-code-textarea"
          style={{
            fontFamily: 'monospace',
            fontSize: 12,
          }}
          placeholder="User-Agent: Mozilla/5.0...&#10;Accept: */*&#10;Connection: close"
        />
        <div style={{ marginTop: 8 }}>
          <Button
            size="small"
            onClick={() => setCustomHeaders(DEFAULT_HEADERS)}
            className="swagger-flat-btn misc-fileleak-button"
          >
            恢复默认
          </Button>
        </div>
      </Modal>
    </>
  );
}
