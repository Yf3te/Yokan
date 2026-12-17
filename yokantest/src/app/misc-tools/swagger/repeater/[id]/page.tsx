'use client';

import React, { useEffect, useState, useCallback } from 'react';
import {
  App,
  Button,
  Tag,
  Typography,
  Input,
  Popover,
  Tooltip,
  Badge,
  Empty,
} from 'antd';
import {
  ArrowLeftOutlined,
  SendOutlined,
  CopyOutlined,
  HistoryOutlined,
  DeleteOutlined,
  SyncOutlined,
  SearchOutlined,
} from '@ant-design/icons';
import { useRouter } from 'next/navigation';
import apiService, { SwaggerCollection, SwaggerEndpoint } from '../../../../api/apiService';
import { MiscResultsWorkspace } from '@/components/layout/MiscResultsWorkspace';

const { Text } = Typography;
const { TextArea } = Input;

interface ParamHistoryItem {
  id: number;
  collection_id: number;
  endpoint_id: number;
  param_name: string;
  param_values: string; // JSON array of values
  param_type: string;
  source: string;
  created_at: string;
  updated_at: string;
}

// Parse param_values JSON string to array
const parseParamValues = (valuesStr: string): string[] => {
  try {
    const arr = JSON.parse(valuesStr);
    return Array.isArray(arr) ? arr : [valuesStr];
  } catch {
    return valuesStr ? [valuesStr] : [];
  }
};

const methodColorMap: Record<string, string> = {
  GET: '#52c41a',
  POST: '#1890ff',
  PUT: '#faad14',
  DELETE: '#ff4d4f',
  PATCH: '#722ed1',
  HEAD: '#13c2c2',
  OPTIONS: '#2f54eb',
};

const DEFAULT_USER_AGENT = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36';

const buildRawRequest = (endpoint: SwaggerEndpoint, collection: SwaggerCollection | null): string => {
  if (endpoint.last_request_payload) {
    try {
      const payload = JSON.parse(endpoint.last_request_payload);
      const savedUrl = payload.url || '';
      const savedMethod = payload.method || endpoint.method || 'GET';
      let path = endpoint.path;
      let host = '';
      if (savedUrl) {
        try {
          const urlObj = new URL(savedUrl);
          path = urlObj.pathname + urlObj.search;
          host = urlObj.host;
        } catch { /* ignore */ }
      }
      if (!host && collection?.base_url) {
        try { host = new URL(collection.base_url).host; } catch { host = ''; }
      }
      let raw = `${savedMethod} ${path} HTTP/1.1\r\n`;
      raw += `Host: ${host}\r\n`;
      const addedHeaders = new Set(['host']);
      if (payload.headers && typeof payload.headers === 'object') {
        Object.entries(payload.headers).forEach(([key, value]) => {
          const lowerKey = key.toLowerCase();
          if (!addedHeaders.has(lowerKey)) {
            raw += `${key}: ${value}\r\n`;
            addedHeaders.add(lowerKey);
          }
        });
      }
      if (!addedHeaders.has('user-agent')) raw += `User-Agent: ${DEFAULT_USER_AGENT}\r\n`;
      if (!addedHeaders.has('accept')) raw += `Accept: */*\r\n`;
      if (!addedHeaders.has('connection')) raw += `Connection: close\r\n`;
      if (payload.body) {
        const bodyStr = typeof payload.body === 'string' ? payload.body : JSON.stringify(payload.body);
        if (!addedHeaders.has('content-type')) raw += `Content-Type: application/json\r\n`;
        raw += `Content-Length: ${bodyStr.length}\r\n\r\n${bodyStr}`;
      } else {
        raw += `\r\n`;
      }
      return raw;
    } catch { /* fallback */ }
  }
  const method = endpoint.method || 'GET';
  const url = new URL(endpoint.full_url || `${collection?.base_url || ''}${endpoint.path}`);
  const path = url.pathname + url.search;
  const host = url.host;
  let raw = `${method} ${path} HTTP/1.1\r\nHost: ${host}\r\nUser-Agent: ${DEFAULT_USER_AGENT}\r\nAccept: */*\r\nConnection: close\r\n`;
  const bodyParams = (endpoint.parameters || []).filter(p => p.in === 'body');
  if (bodyParams.length > 0) {
    const bodyObj: Record<string, any> = {};
    bodyParams.forEach(p => { bodyObj[p.name] = p.example ?? ''; });
    const bodyStr = JSON.stringify(bodyObj, null, 2);
    raw += `Content-Type: application/json\r\nContent-Length: ${bodyStr.length}\r\n\r\n${bodyStr}`;
  } else {
    raw += `\r\n`;
  }
  return raw;
};

const buildRawResponse = (endpoint: SwaggerEndpoint): string => {
  if (!endpoint.last_status && !endpoint.last_response_preview) return '// 发送请求后查看响应';
  const status = endpoint.last_status || 0;
  const statusTexts: Record<number, string> = { 200: 'OK', 201: 'Created', 204: 'No Content', 400: 'Bad Request', 401: 'Unauthorized', 403: 'Forbidden', 404: 'Not Found', 500: 'Internal Server Error' };
  let raw = `HTTP/1.1 ${status} ${statusTexts[status] || 'Unknown'}\r\nContent-Length: ${endpoint.last_response_length || 0}\r\nX-Response-Time: ${endpoint.last_latency_ms || 0}ms\r\n\r\n`;
  if (endpoint.last_response_preview) {
    try { raw += JSON.stringify(JSON.parse(endpoint.last_response_preview), null, 2); }
    catch { raw += endpoint.last_response_preview; }
  }
  return raw;
};

const parseRawRequest = (raw: string): { method: string; url: string; headers: Record<string, string>; body: any } => {
  const lines = raw.split(/\r?\n/);
  const result = { method: 'GET', url: '', headers: {} as Record<string, string>, body: undefined as any };
  if (lines.length === 0) return result;
  const requestMatch = lines[0].match(/^(\w+)\s+(\S+)\s+HTTP/i);
  if (requestMatch) { result.method = requestMatch[1].toUpperCase(); result.url = requestMatch[2]; }
  let bodyStartIndex = -1;
  for (let i = 1; i < lines.length; i++) {
    if (lines[i].trim() === '') { bodyStartIndex = i + 1; break; }
    const colonIndex = lines[i].indexOf(':');
    if (colonIndex > 0) {
      result.headers[lines[i].substring(0, colonIndex).trim()] = lines[i].substring(colonIndex + 1).trim();
    }
  }
  if (bodyStartIndex > 0 && bodyStartIndex < lines.length) {
    const bodyStr = lines.slice(bodyStartIndex).join('\n').trim();
    if (bodyStr) { try { result.body = JSON.parse(bodyStr); } catch { result.body = bodyStr; } }
  }
  return result;
};


export default function SwaggerRepeaterPage({ params }: { params: Promise<{ id: string }> }) {
  const { message } = App.useApp();
  const router = useRouter();
  const [endpoint, setEndpoint] = useState<SwaggerEndpoint | null>(null);
  const [collection, setCollection] = useState<SwaggerCollection | null>(null);
  const [loading, setLoading] = useState(false);
  const [sending, setSending] = useState(false);
  const [rawRequest, setRawRequest] = useState('');
  const [rawResponse, setRawResponse] = useState('');
  const [resolvedParams, setResolvedParams] = useState<{ id: string } | null>(null);
  const [remark, setRemark] = useState('');
  const [savingRemark, setSavingRemark] = useState(false);
  // Parameter history state
  const [paramHistory, setParamHistory] = useState<ParamHistoryItem[]>([]);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [historyVisible, setHistoryVisible] = useState(false);
  const [paramSearchText, setParamSearchText] = useState('');

  useEffect(() => { params.then(setResolvedParams); }, [params]);

  const loadDetail = useCallback(async () => {
    if (!resolvedParams) return;
    setLoading(true);
    try {
      const res = await apiService.infoGathering.swagger.getEndpoint(Number(resolvedParams.id));
      if (res?.success) {
        const payload = res.data || {};
        setEndpoint(payload.endpoint);
        setCollection(payload.collection);
        if (payload.endpoint) {
          setRawRequest(buildRawRequest(payload.endpoint, payload.collection));
          setRawResponse(buildRawResponse(payload.endpoint));
          setRemark(payload.endpoint.remark || '');
        }
      } else {
        message.error(res?.message || '获取详情失败');
      }
    } catch (err) {
      console.error(err);
      message.error('加载接口详情失败');
    } finally {
      setLoading(false);
    }
  }, [resolvedParams]);

  const loadParamHistory = useCallback(async () => {
    if (!collection) return;
    setHistoryLoading(true);
    try {
      const res = await apiService.infoGathering.swagger.getParamHistory(collection.id);
      if (res?.success) {
        setParamHistory(res.data?.params || []);
      }
    } catch (err) {
      console.error('加载参数历史失败:', err);
    } finally {
      setHistoryLoading(false);
    }
  }, [collection]);

  useEffect(() => { if (resolvedParams) loadDetail(); }, [resolvedParams, loadDetail]);
  useEffect(() => { if (collection) loadParamHistory(); }, [collection, loadParamHistory]);

  const handleSend = async () => {
    if (!resolvedParams || !endpoint || !collection) return;
    const parsed = parseRawRequest(rawRequest);
    let fullUrl = parsed.url;
    if (!fullUrl.startsWith('http')) {
      const host = parsed.headers['Host'] || parsed.headers['host'] || new URL(collection.base_url).host;
      const scheme = collection.base_url.startsWith('https') ? 'https' : 'http';
      fullUrl = `${scheme}://${host}${parsed.url}`;
    }
    setSending(true);
    try {
      const res = await apiService.infoGathering.swagger.replay({
        endpoint_id: Number(resolvedParams.id),
        url: fullUrl,
        method: parsed.method,
        headers: parsed.headers,
        body: parsed.body,
        base_url: collection.base_url,
      });
      if (res?.success) {
        message.success('发送完成，参数已自动保存');
        const detailRes = await apiService.infoGathering.swagger.getEndpoint(Number(resolvedParams.id));
        if (detailRes?.success && detailRes.data?.endpoint) {
          const updatedEndpoint = detailRes.data.endpoint;
          setEndpoint(updatedEndpoint);
          setRawResponse(buildRawResponse(updatedEndpoint));
        }
        // Refresh parameter history (backend auto-saved params)
        loadParamHistory();
      } else {
        message.error(res?.message || '请求失败');
      }
    } catch (err) {
      console.error(err);
      message.error('请求发送失败');
    } finally {
      setSending(false);
    }
  };

  const handleCopyParam = (paramName: string, value: string) => {
    // Simply copy value to clipboard
    navigator.clipboard.writeText(value)
      .then(() => message.success(`${paramName} 值已复制`))
      .catch(() => message.error('复制失败'));
  };

  const handleDeleteParam = async (id: number) => {
    try {
      await apiService.infoGathering.swagger.deleteParamHistory(id);
      message.success('已删除');
      loadParamHistory();
    } catch { message.error('删除失败'); }
  };

  const copyToClipboard = (text: string, label: string) => {
    navigator.clipboard.writeText(text).then(() => message.success(`${label}已复制`)).catch(() => message.error('复制失败'));
  };

  const handleSaveRemark = async () => {
    if (!resolvedParams || !endpoint) return;
    setSavingRemark(true);
    try {
      const res = await apiService.infoGathering.swagger.updateEndpoint(Number(resolvedParams.id), { remark });
      if (res?.success) { message.success('备注已保存'); setEndpoint({ ...endpoint, remark }); }
      else message.error(res?.message || '保存失败');
    } catch { message.error('保存备注失败'); }
    finally { setSavingRemark(false); }
  };

  if (!resolvedParams) return <div className="swagger-muted" style={{ padding: 12, fontSize: 12 }}>加载中...</div>;

  const currentMethod = endpoint?.method || 'GET';

  // Filter params by search text
  const filteredParamHistory = paramHistory.filter(item =>
    item.param_name.toLowerCase().includes(paramSearchText.toLowerCase())
  );

  const historyContent = (
    <div style={{ width: 500, maxHeight: 500 }}>
      {/* Search box */}
      <div className="swagger-repeater-search-border" style={{ padding: '8px 8px 4px 8px' }}>
        <Input
          placeholder="搜索参数名..."
          prefix={<SearchOutlined className="swagger-muted" style={{ fontSize: 11 }} />}
          value={paramSearchText}
          onChange={(e) => setParamSearchText(e.target.value)}
          allowClear
          size="small"
          style={{ fontSize: 11 }}
        />
      </div>
      
      {/* Params table */}
      <div style={{ maxHeight: 420, overflow: 'auto' }}>
        {filteredParamHistory.length === 0 ? (
          <Empty 
            description={paramHistory.length === 0 ? "暂无参数历史（发送测试后自动保存）" : "未找到匹配的参数"} 
            image={Empty.PRESENTED_IMAGE_SIMPLE} 
            style={{ padding: 20 }} 
          />
        ) : (
          <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 11 }}>
            <thead>
              <tr className="swagger-repeater-th" style={{ position: 'sticky', top: 0, zIndex: 10 }}>
                <th className="swagger-repeater-th" style={{ padding: '6px 8px', textAlign: 'left', width: '35%' }}>参数名</th>
                <th className="swagger-repeater-th" style={{ padding: '6px 8px', textAlign: 'left' }}>参数值</th>
                <th className="swagger-repeater-th" style={{ padding: '6px 8px', textAlign: 'center', width: 40 }}>操作</th>
              </tr>
            </thead>
            <tbody>
              {filteredParamHistory.map((item) => {
                const values = parseParamValues(item.param_values);
                return (
                  <tr key={item.id} className="swagger-repeater-tr">
                    <td style={{ padding: '6px 8px', verticalAlign: 'top' }}>
                      <Text strong className="swagger-repeater-param-name" style={{ fontSize: 11 }}>{item.param_name}</Text>
                    </td>
                    <td style={{ padding: '6px 8px' }}>
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
                        {values.map((val, idx) => (
                          <Tag
                            key={idx}
                            style={{ cursor: 'pointer', fontSize: 10, margin: 0 }}
                            color="blue"
                            onClick={() => handleCopyParam(item.param_name, val)}
                          >
                            <Tooltip title={`点击复制: ${val}`}>
                              <span style={{ display: 'inline-block', maxWidth: 180, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                                {val}
                              </span>
                            </Tooltip>
                          </Tag>
                        ))}
                      </div>
                    </td>
                    <td style={{ padding: '6px 8px', textAlign: 'center' }}>
                      <Tooltip title="删除此参数">
                        <Button type="text" size="small" danger icon={<DeleteOutlined style={{ fontSize: 10 }} />}
                          onClick={() => handleDeleteParam(item.id)} />
                      </Tooltip>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );

  const repeaterActions = (
    <>
      <Button size="small" icon={<ArrowLeftOutlined />} onClick={() => router.back()} className="swagger-flat-btn misc-fileleak-button">
        返回
      </Button>
      <Button size="small" icon={<SendOutlined />} loading={sending} onClick={handleSend} className="swagger-primary-btn misc-fileleak-button">
        发送
      </Button>
      <Popover
        content={historyContent}
        title={
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <HistoryOutlined />
            <span>参数历史</span>
            <Badge count={paramHistory.length} size="small" />
            <Button
              type="text"
              size="small"
              icon={<SyncOutlined style={{ fontSize: 10 }} />}
              onClick={(e) => {
                e.stopPropagation();
                loadParamHistory();
              }}
              loading={historyLoading}
            />
          </div>
        }
        trigger="click"
        open={historyVisible}
        onOpenChange={setHistoryVisible}
        placement="bottomLeft"
      >
        <Button size="small" icon={<HistoryOutlined />} loading={historyLoading} className="swagger-flat-btn misc-fileleak-button">
          参数历史 {paramHistory.length > 0 ? <Badge count={paramHistory.length} size="small" style={{ marginLeft: 4 }} /> : null}
        </Button>
      </Popover>
    </>
  );

  return (
    <MiscResultsWorkspace
      title="接口重放"
      meta={
        <>
          <span>{collection?.title || 'Swagger 集合'}</span>
          <span>{endpoint?.path || '未选择接口'}</span>
          {endpoint?.last_latency_ms !== undefined ? <span>{endpoint.last_latency_ms}ms</span> : null}
        </>
      }
      badges={
        <>
          <Tag style={{ background: methodColorMap[currentMethod?.toUpperCase()] || '#666', color: '#fff', border: 'none', fontSize: 11, padding: '0 6px', margin: 0, lineHeight: '20px' }}>
            {currentMethod}
          </Tag>
          {endpoint ? <Tag color="blue">#{endpoint.id}</Tag> : null}
          {endpoint?.last_status ? (
            <Tag color={endpoint.last_status >= 200 && endpoint.last_status < 300 ? 'success' : endpoint.last_status >= 400 ? 'error' : 'warning'}>
              {endpoint.last_status}
            </Tag>
          ) : null}
        </>
      }
      className="swagger-repeater-workspace"
    >
      <div className="app-inline-stack swagger-repeater-stack">
        <div className="misc-primary-toolbar swagger-repeater-primary-toolbar">
          <div className="misc-primary-target swagger-repeater-remark-target">
            <span className="misc-primary-label">接口备注</span>
            <Input.TextArea
              value={remark}
              onChange={(e) => setRemark(e.target.value)}
              placeholder="添加备注..."
              autoSize={{ minRows: 1, maxRows: 1 }}
              className="swagger-remark-input misc-plain-textarea compact"
              style={{ fontSize: 11, resize: 'none', padding: '2px 6px', flex: 1, minWidth: 150 }}
              onBlur={handleSaveRemark}
              disabled={savingRemark}
            />
            <span className="misc-primary-hint">{endpoint?.summary || '接口详情'}</span>
          </div>
          <div className="misc-primary-actions">
            {repeaterActions}
          </div>
        </div>

        <div className="app-split-layout">
          <div className="app-split-column secondary">
            <div className="tool-pane" style={{ flex: 1 }}>
              <div className="tool-pane-header">
                <div className="tool-pane-title">
                  <span>请求包 (raw)</span>
                </div>
                <div className="tool-inline-actions">
                  <Button size="small" icon={<CopyOutlined />} onClick={() => copyToClipboard(rawRequest, '请求包')} className="swagger-flat-btn misc-fileleak-button">
                    复制
                  </Button>
                </div>
              </div>
              <div className="tool-pane-body" style={{ padding: 0 }}>
                <TextArea
                  value={rawRequest}
                  onChange={(e) => setRawRequest(e.target.value)}
                  className="swagger-repeater-textarea misc-plain-textarea"
                  style={{ height: '100%', width: '100%', fontFamily: 'var(--font-geist-mono), monospace', fontSize: 11, lineHeight: '1.5', border: 'none', resize: 'none', padding: 8 }}
                  placeholder="GET /api/path HTTP/1.1&#10;Host: example.com&#10;&#10;"
                />
              </div>
            </div>
          </div>

          <div className="app-split-column secondary">
            <div className="tool-pane" style={{ flex: 1 }}>
              <div className="tool-pane-header">
                <div className="tool-pane-title">
                  <span>响应包 (raw)</span>
                </div>
                <div className="tool-inline-actions">
                  <Button size="small" icon={<CopyOutlined />} onClick={() => copyToClipboard(rawResponse, '响应包')} className="swagger-flat-btn misc-fileleak-button">
                    复制
                  </Button>
                  {endpoint?.last_response_length !== undefined ? <span className="tool-pane-meta">{endpoint.last_response_length}B</span> : null}
                </div>
              </div>
              <div className="tool-pane-body" style={{ padding: 0 }}>
                <pre className="swagger-repeater-response" style={{ whiteSpace: 'pre-wrap', wordBreak: 'break-all', margin: 0, padding: 8, fontFamily: 'var(--font-geist-mono), monospace', fontSize: 11, lineHeight: '1.5', height: '100%', overflow: 'auto' }}>
                  {rawResponse}
                </pre>
              </div>
            </div>
          </div>
        </div>
      </div>
    </MiscResultsWorkspace>
  );
}
