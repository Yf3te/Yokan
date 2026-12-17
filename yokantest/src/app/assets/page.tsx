'use client';

import { useEffect, useMemo, useState } from 'react';
import {
  Button,
  Form,
  Input,
  Modal,
  Popconfirm,
  Select,
  Table,
  Tag,
  Tabs,
  Tooltip,
  App,
} from 'antd';
import {
  DeleteOutlined,
  EditOutlined,
  ExportOutlined,
  FolderOutlined,
  GlobalOutlined,
  ImportOutlined,
  LinkOutlined,
  PlusOutlined,
  ReloadOutlined,
  SearchOutlined,
  CloudOutlined,
} from '@ant-design/icons';
import type { ColumnsType } from 'antd/es/table';

import { AppPageShell } from '@/components/layout/AppPageShell';
import { resolveResultTableScroll } from '@/components/resultTableScroll';
import TargetActionText from '@/components/TargetActionText';
import apiService from '../api/apiService';

const { TextArea } = Input;
const { Option } = Select;

type AssetStatus = 'untested' | 'testing' | 'tested' | 'vulnerable' | 'safe';

interface Asset {
  id: number;
  type: 'url' | 'domain' | 'port';
  value: string;
  title?: string;
  source?: string;
  group?: string;
  tags?: string;
  test_status: AssetStatus;
  notes?: string;
  created_at?: string;
}

type RawAsset = Partial<Asset> & Record<string, unknown>;

const statusConfig: Record<AssetStatus, { label: string; color: string }> = {
  untested: { label: '未测试', color: 'default' },
  testing: { label: '测试中', color: 'processing' },
  tested: { label: '已测试', color: 'blue' },
  vulnerable: { label: '存在漏洞', color: 'error' },
  safe: { label: '安全', color: 'success' },
};

const statusOptions = Object.entries(statusConfig).map(([value, config]) => ({
  value: value as AssetStatus,
  label: config.label,
}));

const typeConfig = {
  url: { label: 'URL', color: 'blue', icon: <LinkOutlined /> },
  domain: { label: '域名', color: 'green', icon: <GlobalOutlined /> },
  port: { label: 'IP:Port', color: 'orange', icon: <CloudOutlined /> },
};

const detectAssetType = (value: string): Asset['type'] => {
  const nextValue = value.trim();
  if (nextValue.startsWith('http://') || nextValue.startsWith('https://')) return 'url';
  if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}:\d+$/.test(nextValue)) return 'port';
  if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(nextValue)) return 'port';
  return 'domain';
};

const isAssetStatus = (value: unknown): value is AssetStatus =>
  value === 'untested' || value === 'testing' || value === 'tested' || value === 'vulnerable' || value === 'safe';

const pickFirstString = (...values: unknown[]) => {
  for (const value of values) {
    if (typeof value === 'string' && value.trim().length > 0) {
      return value.trim();
    }
  }
  return '';
};

const parseAssetId = (value: unknown): number | null => {
  if (typeof value === 'number' && Number.isInteger(value) && value > 0) {
    return value;
  }

  if (typeof value !== 'string') {
    return null;
  }

  const trimmed = value.trim();
  if (/^\d+$/.test(trimmed)) {
    return Number(trimmed);
  }

  const legacyCompositeKey = trimmed.match(/^(\d+)-/);
  return legacyCompositeKey ? Number(legacyCompositeKey[1]) : null;
};

const normalizeAssetItem = (item: RawAsset, fallbackIndex: number): Asset | null => {
  const value = pickFirstString(
    item.value,
    item.url,
    item.domain,
    item.host,
    typeof item.ip === 'string' && typeof item.port === 'number' ? `${item.ip}:${item.port}` : '',
    item.ip,
  );

  if (!value) {
    return null;
  }

  const rawType = typeof item.type === 'string' ? item.type.toLowerCase() : '';
  const normalizedType = rawType === 'url' || rawType === 'domain' || rawType === 'port'
    ? rawType
    : detectAssetType(value);

  const rawId = parseAssetId(item.id) ?? fallbackIndex + 1;
  const rawStatus = typeof item.test_status === 'string' ? item.test_status : item.testStatus;

  return {
    id: rawId,
    value,
    type: normalizedType,
    title: pickFirstString(item.title),
    source: pickFirstString(item.source),
    group: pickFirstString(item.group),
    tags: pickFirstString(item.tags),
    notes: pickFirstString(item.notes),
    created_at: pickFirstString(item.created_at, item.createdAt),
    test_status: isAssetStatus(rawStatus) ? rawStatus : 'untested',
  };
};

const resolveAssetItems = (response: any): Asset[] => {
  const candidates = [
    response?.assets,
    response?.data?.assets,
    response?.data?.items,
    response?.items,
    Array.isArray(response?.data) ? response.data : null,
    Array.isArray(response) ? response : null,
  ];
  const rawItems = candidates.find((candidate) => Array.isArray(candidate));
  if (!Array.isArray(rawItems)) {
    return [];
  }

  return rawItems
    .map((item, index) => normalizeAssetItem((item ?? {}) as RawAsset, index))
    .filter((item): item is Asset => item !== null);
};

export default function AssetsPage() {
  const { message } = App.useApp();
  const [allAssets, setAllAssets] = useState<Asset[]>([]);
  const [loading, setLoading] = useState(false);
  const [searchText, setSearchText] = useState('');
  const [typeFilter, setTypeFilter] = useState<string>('all');
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [activeGroup, setActiveGroup] = useState<string>('__all__');
  const [isImportModalVisible, setIsImportModalVisible] = useState(false);
  const [isCreateModalVisible, setIsCreateModalVisible] = useState(false);
  const [importText, setImportText] = useState('');
  const [selectedRowKeys, setSelectedRowKeys] = useState<React.Key[]>([]);
  const [savingStatusIds, setSavingStatusIds] = useState<Set<number>>(() => new Set());
  const [editingNotesAsset, setEditingNotesAsset] = useState<Asset | null>(null);
  const [notesDraft, setNotesDraft] = useState('');
  const [savingNotes, setSavingNotes] = useState(false);
  const [createForm] = Form.useForm();

  useEffect(() => {
    void loadAssets();
  }, []);

  const loadAssets = async () => {
    setLoading(true);
    try {
      const response = await apiService.assets.list({ limit: 999999, offset: 0 });
      setAllAssets(resolveAssetItems(response));
    } catch {
      message.error('加载资产失败');
    } finally {
      setLoading(false);
    }
  };

  const groups = useMemo(() => {
    const map = new Map<string, Asset[]>();
    map.set('__all__', allAssets);
    for (const asset of allAssets) {
      const groupName = asset.group || '未分组';
      if (!map.has(groupName)) {
        map.set(groupName, []);
      }
      map.get(groupName)!.push(asset);
    }
    return map;
  }, [allAssets]);

  const currentAssets = useMemo(() => {
    const base = groups.get(activeGroup) || [];
    return base.filter((asset) => {
      const matchSearch = !searchText || asset.value.toLowerCase().includes(searchText.toLowerCase());
      const matchType = typeFilter === 'all' || asset.type === typeFilter;
      const matchStatus = statusFilter === 'all' || asset.test_status === statusFilter;
      return matchSearch && matchType && matchStatus;
    });
  }, [activeGroup, groups, searchText, statusFilter, typeFilter]);

  const tabItems = useMemo(() => {
    const items: Array<{ key: string; label: string }> = [{ key: '__all__', label: `全部 ${allAssets.length}` }];
    for (const [groupName, list] of groups.entries()) {
      if (groupName === '__all__') continue;
      items.push({ key: groupName, label: `${groupName} ${list.length}` });
    }
    return items;
  }, [allAssets.length, groups]);

  const currentGroupLabel = activeGroup === '__all__' ? '全部' : activeGroup;

  const handleBatchImport = async () => {
    if (!importText.trim()) {
      message.error('请输入要导入的资产');
      return;
    }

    const lines = importText
      .split('\n')
      .map((line) => line.trim())
      .filter((line) => line.length > 0);
    const assetsToImport = lines.map((line) => ({ type: detectAssetType(line), value: line }));

    try {
      const response = await apiService.assets.batchImport({ source: 'manual', assets: assetsToImport });
      message.success(`导入完成：新增 ${response.created ?? 0} 条，跳过 ${response.skipped ?? 0} 条`);
      setImportText('');
      setIsImportModalVisible(false);
      void loadAssets();
    } catch {
      message.error('导入失败');
    }
  };

  const handleCreateAsset = async () => {
    try {
      const values = await createForm.validateFields();
      await apiService.assets.create({
        type: values.type || detectAssetType(values.value),
        value: values.value,
        title: values.title || '',
        group: values.group || '',
        notes: values.notes || '',
        test_status: 'untested',
      });
      message.success('创建成功');
      createForm.resetFields();
      setIsCreateModalVisible(false);
      void loadAssets();
    } catch (error: any) {
      if (error.errorFields) {
        message.error('请填写必填项');
      } else {
        message.error('创建失败');
      }
    }
  };

  const setAssetStatusSaving = (id: number, saving: boolean) => {
    setSavingStatusIds((prev) => {
      const next = new Set(prev);
      if (saving) {
        next.add(id);
      } else {
        next.delete(id);
      }
      return next;
    });
  };

  const patchAssetLocally = (id: number, patch: Partial<Asset>) => {
    setAllAssets((prev) => prev.map((asset) => (asset.id === id ? { ...asset, ...patch } : asset)));
  };

  const handleUpdateStatus = async (asset: Asset, nextStatus: AssetStatus) => {
    if (asset.test_status === nextStatus) {
      return;
    }

    const previousStatus = asset.test_status;
    patchAssetLocally(asset.id, { test_status: nextStatus });
    setAssetStatusSaving(asset.id, true);

    try {
      await apiService.assets.updateStatus(asset.id, nextStatus);
      message.success('测试状态已更新');
    } catch {
      patchAssetLocally(asset.id, { test_status: previousStatus });
      message.error('更新测试状态失败');
    } finally {
      setAssetStatusSaving(asset.id, false);
    }
  };

  const openNotesEditor = (asset: Asset) => {
    setEditingNotesAsset(asset);
    setNotesDraft(asset.notes || '');
  };

  const handleSaveNotes = async () => {
    if (!editingNotesAsset) {
      return;
    }

    const targetAsset = editingNotesAsset;
    const previousNotes = targetAsset.notes || '';
    const nextNotes = notesDraft;
    setSavingNotes(true);
    patchAssetLocally(targetAsset.id, { notes: nextNotes });

    try {
      await apiService.assets.updateNotes(targetAsset.id, nextNotes);
      message.success('备注已保存');
      setEditingNotesAsset(null);
      setNotesDraft('');
    } catch {
      patchAssetLocally(targetAsset.id, { notes: previousNotes });
      message.error('保存备注失败');
    } finally {
      setSavingNotes(false);
    }
  };

  const handleDeleteAsset = async (id: number) => {
    try {
      await apiService.assets.delete(id);
      message.success('删除成功');
      setAllAssets((prev) => prev.filter((asset) => asset.id !== id));
      setSelectedRowKeys((prev) => prev.filter((key) => parseAssetId(key) !== id));
      void loadAssets();
    } catch {
      message.error('删除失败');
    }
  };

  const batchDelete = async () => {
    if (selectedRowKeys.length === 0) return;
    const assetIds = Array.from(
      new Set(
        selectedRowKeys
          .map((key) => parseAssetId(key))
          .filter((id): id is number => id !== null),
      ),
    );

    if (assetIds.length === 0) {
      message.error('没有可删除的有效资产ID');
      return;
    }

    if (assetIds.length !== selectedRowKeys.length) {
      message.warning('已忽略无法识别ID的资产选择');
    }

    try {
      await apiService.assets.batchDelete(assetIds);
      message.success(`已删除 ${assetIds.length} 个资产`);
      setAllAssets((prev) => prev.filter((asset) => !assetIds.includes(asset.id)));
      setSelectedRowKeys([]);
      void loadAssets();
    } catch {
      message.error('删除失败');
    }
  };

  const exportAsCSV = () => {
    if (currentAssets.length === 0) {
      message.warning('当前没有资产');
      return;
    }

    const exportData = currentAssets.map((asset) => ({
      类型: typeConfig[asset.type]?.label || asset.type,
      资产值: asset.value,
      状态: statusConfig[asset.test_status]?.label || asset.test_status,
      分组: asset.group || '',
      备注: asset.notes || '',
    }));

    const headers = Object.keys(exportData[0]);
    const csv = [
      headers.join(','),
      ...exportData.map((row) =>
        headers.map((header) => `"${String(row[header as keyof typeof row]).replace(/"/g, '""')}"`).join(',')
      ),
    ].join('\n');

    const blob = new Blob(['\uFEFF' + csv], { type: 'text/csv;charset=utf-8;' });
    const link = document.createElement('a');
    link.setAttribute('href', URL.createObjectURL(blob));
    link.setAttribute('download', `assets_${activeGroup}_${Date.now()}.csv`);
    link.style.visibility = 'hidden';
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    message.success(`已导出 ${currentAssets.length} 条`);
  };

  const columns: ColumnsType<Asset> = [
    {
      title: '类型',
      dataIndex: 'type',
      key: 'type',
      width: 96,
      render: (type: string) => {
        const config = typeConfig[type as keyof typeof typeConfig];
        if (!config) return <Tag>{type}</Tag>;
        return (
          <Tag color={config.color} style={{ margin: 0 }}>
            {config.icon} {config.label}
          </Tag>
        );
      },
    },
    {
      title: '资产值',
      dataIndex: 'value',
      key: 'value',
      render: (value: string) => (
        <div className="app-assets-value">
          <TargetActionText
            value={value}
            className="app-assets-value-main"
            onOnlyDomain={(domain) => {
              setSearchText(domain);
              setTypeFilter('all');
            }}
          />
        </div>
      ),
    },
    {
      title: '测试状态',
      dataIndex: 'test_status',
      key: 'test_status',
      width: 130,
      render: (status: AssetStatus, record: Asset) => (
        <Select
          size="small"
          value={status}
          options={statusOptions}
          loading={savingStatusIds.has(record.id)}
          disabled={savingStatusIds.has(record.id)}
          style={{ width: 112 }}
          onChange={(nextStatus) => void handleUpdateStatus(record, nextStatus)}
        />
      ),
    },
    {
      title: '备注',
      dataIndex: 'notes',
      key: 'notes',
      width: 220,
      ellipsis: true,
      render: (notes: string, record: Asset) => (
        <div style={{ display: 'flex', alignItems: 'center', gap: 6, minWidth: 0 }}>
          <Tooltip title={notes || '点击编辑备注'}>
            <span
              style={{
                color: notes ? 'inherit' : 'var(--text-muted)',
                flex: 1,
                minWidth: 0,
                overflow: 'hidden',
                textOverflow: 'ellipsis',
                whiteSpace: 'nowrap',
              }}
            >
              {notes || '-'}
            </span>
          </Tooltip>
          <Tooltip title="编辑备注">
            <Button
              type="text"
              size="small"
              icon={<EditOutlined />}
              onClick={() => openNotesEditor(record)}
            />
          </Tooltip>
        </div>
      ),
    },
    {
      title: '创建时间',
      dataIndex: 'created_at',
      key: 'created_at',
      width: 160,
      render: (time: string) => (time ? new Date(time).toLocaleString('zh-CN') : '-'),
    },
    {
      title: '操作',
      key: 'action',
      width: 88,
      fixed: 'right',
      render: (_: unknown, record: Asset) => (
        <Popconfirm title="确定删除此资产？" onConfirm={() => handleDeleteAsset(record.id)}>
          <Button type="text" danger size="small" icon={<DeleteOutlined />}>
            删除
          </Button>
        </Popconfirm>
      ),
    },
  ];

  return (
    <AppPageShell
      title="资产管理"
      meta={
        <>
          <span>分组 {currentGroupLabel}</span>
          <span>筛选结果 {currentAssets.length}</span>
          <span>总资产 {allAssets.length}</span>
        </>
      }
      badges={<Tag color="green">资产</Tag>}
    >
      <div className="app-inline-stack">
        <Tabs
          activeKey={activeGroup}
          onChange={(key) => {
            setActiveGroup(key);
            setSelectedRowKeys([]);
          }}
          items={tabItems}
          className="cyber-tabs app-dense-tabs"
          style={{ flexShrink: 0, marginBottom: 0 }}
        />

        <div className="app-toolbar-row app-toolbar-row-tight app-toolbar-row-borderless app-assets-toolbar">
          <div className="app-toolbar-cluster">
            <FolderOutlined />
            <span>当前 {currentAssets.length} 条</span>
            {selectedRowKeys.length > 0 ? <span>已选 {selectedRowKeys.length} 条</span> : null}
          </div>
          <div className="app-toolbar-cluster">
            <Button size="small" icon={<ReloadOutlined />} onClick={() => void loadAssets()}>
              刷新
            </Button>
            <Button size="small" icon={<PlusOutlined />} type="primary" onClick={() => setIsCreateModalVisible(true)}>
              创建
            </Button>
            <Button size="small" icon={<ImportOutlined />} onClick={() => setIsImportModalVisible(true)}>
              导入
            </Button>
            <Button size="small" icon={<ExportOutlined />} onClick={exportAsCSV} disabled={currentAssets.length === 0}>
              导出
            </Button>
            {selectedRowKeys.length > 0 ? (
              <Popconfirm title={`确定删除选中的 ${selectedRowKeys.length} 个资产？`} onConfirm={batchDelete}>
                <Button size="small" danger icon={<DeleteOutlined />}>
                  删除选中
                </Button>
              </Popconfirm>
            ) : null}
          </div>
          <div className="app-toolbar-cluster">
            <Select value={typeFilter} onChange={setTypeFilter} style={{ width: 110 }} size="small">
              <Option value="all">全部类型</Option>
              <Option value="url">URL</Option>
              <Option value="domain">域名</Option>
              <Option value="port">IP:Port</Option>
            </Select>
            <Select value={statusFilter} onChange={setStatusFilter} style={{ width: 120 }} size="small">
              <Option value="all">全部状态</Option>
              {statusOptions.map((option) => (
                <Option key={option.value} value={option.value}>{option.label}</Option>
              ))}
            </Select>
            <Input
              size="small"
              style={{ width: 220 }}
              placeholder="搜索资产值"
              prefix={<SearchOutlined />}
              value={searchText}
              onChange={(event) => setSearchText(event.target.value)}
              allowClear
            />
          </div>
        </div>

        <div className="tool-pane app-page-fill">
          <div className="tool-pane-header">
            <div className="tool-pane-title">资产列表</div>
            <div className="tool-pane-meta">
              <span>分组 {currentGroupLabel}</span>
              <span>显示 {currentAssets.length}</span>
            </div>
          </div>
          <div className="tool-pane-body app-table-pane-body">
            <Table
              columns={columns}
              dataSource={currentAssets}
              rowKey={(record) => record.id}
              size="small"
              loading={loading}
              className="yokan-flex-table cyber-table app-assets-table"
              tableLayout="fixed"
              scroll={resolveResultTableScroll(columns, { y: '100%' })}
              rowSelection={{ selectedRowKeys, onChange: setSelectedRowKeys }}
              pagination={{
                defaultPageSize: 50,
                showSizeChanger: true,
                pageSizeOptions: ['50', '100', '200', '500'],
                showTotal: (total, range) => `${range[0]}-${range[1]} / 共 ${total} 条`,
                showQuickJumper: true,
                size: 'small',
              }}
            />
          </div>
        </div>
      </div>

      <Modal
        title="批量导入资产"
        open={isImportModalVisible}
        onOk={handleBatchImport}
        onCancel={() => {
          setIsImportModalVisible(false);
          setImportText('');
        }}
        width={600}
      >
        <div className="app-modal-note">每行一个资产，支持 URL、域名、IP:Port，系统会自动识别类型并去重。</div>
        <TextArea
          placeholder={`示例:\nhttps://example.com\nwww.example.com\n192.168.1.1:8080`}
          value={importText}
          onChange={(event) => setImportText(event.target.value)}
          rows={10}
        />
      </Modal>

      <Modal
        title={editingNotesAsset ? `编辑备注：${editingNotesAsset.value}` : '编辑备注'}
        open={Boolean(editingNotesAsset)}
        onOk={() => void handleSaveNotes()}
        confirmLoading={savingNotes}
        onCancel={() => {
          if (!savingNotes) {
            setEditingNotesAsset(null);
            setNotesDraft('');
          }
        }}
        width={560}
        okText="保存"
        cancelText="取消"
      >
        <TextArea
          value={notesDraft}
          onChange={(event) => setNotesDraft(event.target.value)}
          rows={6}
          placeholder="填写资产备注、测试结论或后续处理记录"
          maxLength={2000}
          showCount
        />
      </Modal>

      <Modal
        title="创建资产"
        open={isCreateModalVisible}
        onOk={handleCreateAsset}
        onCancel={() => {
          setIsCreateModalVisible(false);
          createForm.resetFields();
        }}
        width={500}
      >
        <Form form={createForm} layout="vertical" style={{ marginTop: 16 }}>
          <Form.Item name="value" label="资产值" rules={[{ required: true, message: '请输入资产值' }]}>
            <Input placeholder="例如：https://example.com 或 192.168.1.1:8080" />
          </Form.Item>
          <Form.Item name="type" label="资产类型">
            <Select placeholder="留空自动识别">
              <Option value="url">URL</Option>
              <Option value="domain">域名</Option>
              <Option value="port">IP:Port</Option>
            </Select>
          </Form.Item>
          <Form.Item name="title" label="标题">
            <Input placeholder="可选" />
          </Form.Item>
          <Form.Item name="group" label="分组">
            <Input placeholder="可选" />
          </Form.Item>
          <Form.Item name="notes" label="备注">
            <TextArea rows={3} placeholder="可选" />
          </Form.Item>
        </Form>
      </Modal>
    </AppPageShell>
  );
}
