'use client';

import React, { useState, useEffect } from 'react';
import {
  Table,
  Button,
  Input,
  Space,
  Modal,
  Form,
  App,
  Popconfirm,
  Upload,
  Progress,
  Tag,
  Alert
} from 'antd';
import ProgressModal from '../../../components/ProgressModal';
import BackgroundTaskIndicator from '../../../components/BackgroundTaskIndicator';
import {
  PlusOutlined,
  EditOutlined,
  DeleteOutlined,
  SearchOutlined,
  ImportOutlined,
  ExportOutlined,
  MergeCellsOutlined,
  ScanOutlined
} from '@ant-design/icons';
import apiService from '../../api/apiService';
import { getApiBaseUrl } from '@/utils/apiConfig';
import { useFingerprintContext } from '../../../contexts/FingerprintContext';

const { Search } = Input;
const { TextArea } = Input;

interface Fingerprint {
  id: number;
  name: string;
  category: string;
  version?: string;
  description?: string;
  author?: string;
  references?: string;
  rules: string; // JSON字符串，包含指纹识别规则
  priority: number;
  created_at: string;
  updated_at: string;
}

export default function FingerprintManagement() {
  const { message, modal } = App.useApp();
  const { allFingerprints, setAllFingerprints, isLoaded, setIsLoaded } = useFingerprintContext();
  const [filteredFingerprints, setFilteredFingerprints] = useState<Fingerprint[]>([]); // 搜索过滤后的结果
  const [loading, setLoading] = useState(false);
  const [searchText, setSearchText] = useState('');
  const [modalVisible, setModalVisible] = useState(false);
  const [editingFingerprint, setEditingFingerprint] = useState<Fingerprint | null>(null);
  const [merging, setMerging] = useState(false);
  const [detecting, setDetecting] = useState(false);
  const [form] = Form.useForm();

  // 导入相关状态
  const [importModalVisible, setImportModalVisible] = useState(false);
  const [importedRules, setImportedRules] = useState<any[]>([]);
  const [duplicateRules, setDuplicateRules] = useState<any[]>([]);
  const [importProgress, setImportProgress] = useState(0);
  const [importStep, setImportStep] = useState<'upload' | 'preview' | 'duplicate' | 'merge'>('upload');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [fileAnalysis, setFileAnalysis] = useState<any>(null);
  const [hasCheckedDuplicates, setHasCheckedDuplicates] = useState(false);
  const [mainPageCheckedDuplicates, setMainPageCheckedDuplicates] = useState(false);
  const [mainPageDuplicates, setMainPageDuplicates] = useState<any[]>([]);

  // 进度模态框状态
  const [progressModalVisible, setProgressModalVisible] = useState(false);
  const [progressTitle, setProgressTitle] = useState('');
  const [currentTaskId, setCurrentTaskId] = useState('');

  // 前端分页状态 - 默认每页10条
  interface PaginationState {
    current: number;
    pageSize: number;
    total: number;
    showSizeChanger: boolean;
    showQuickJumper: boolean;
    showTotal: (total: number) => string;
    pageSizeOptions: string[];
  }

  const [pagination, setPagination] = useState<PaginationState>({
    current: 1,
    pageSize: 20,
    total: 0,
    showSizeChanger: true,
    showQuickJumper: true,
    showTotal: (total: number) => `共 ${total} 个指纹`,
    pageSizeOptions: ['20', '50', '100']
  });

  useEffect(() => {
    // 🔥 修复：只在未加载时加载数据，避免重复加载
    if (!isLoaded) {
      console.log('🔄 触发加载指纹数据 - isLoaded:', isLoaded);
      loadAllFingerprints();
    } else if (allFingerprints.length > 0) {
      // 如果已加载且有数据，直接使用Context中的数据
      console.log('✅ 使用缓存的指纹数据，共', allFingerprints.length, '条');
      setFilteredFingerprints(allFingerprints);
      setPagination(prev => ({ ...prev, total: allFingerprints.length }));
    }
  }, [isLoaded]); // 🔥 只依赖 isLoaded，避免空数据时重复触发

  // 移除示例数据逻辑，不再使用

  // 加载全部指纹规则到内存（启动时调用一次）
  const loadAllFingerprints = async () => {
    setLoading(true);
    try {
      console.log('🚀 开始加载全部指纹规则到前端内存...');
      const response = await apiService.fingerprintRecognition.getRules({ load_all: 'true' });
      console.log('指纹API响应:', response);

      // 检查不同的响应格式
      // apiService.getRules 返回的是 response.data，所以 response 就是后端返回的 JSON
      // 后端格式: { success: true, data: { rules: [...], total: ..., page: ..., page_size: ... } }
      let backendFingerprints: any[] = [];

      // 🔥 修复：正确解析后端返回格式
      // 格式1: { success: true, data: { rules: [...] } } - 后端标准格式
      if (response && response.success && response.data?.rules) {
        backendFingerprints = response.data.rules;
        console.log('📋 使用格式1解析: response.data.rules');
      }
      // 格式2: { data: { rules: [...] } } - 无success字段
      else if (response && response.data?.rules) {
        backendFingerprints = response.data.rules;
        console.log('📋 使用格式2解析: response.data.rules (无success)');
      }
      // 格式3: { rules: [...] } - 直接返回rules
      else if (response && response.rules) {
        backendFingerprints = response.rules;
        console.log('📋 使用格式3解析: response.rules');
      }
      // 格式4: [...] - 直接返回数组
      else if (Array.isArray(response)) {
        backendFingerprints = response;
        console.log('📋 使用格式4解析: 直接数组');
      }
      // 格式5: 嵌套的 response.data.data.rules (axios 包装)
      else if (response && response.data && response.data.data?.rules) {
        backendFingerprints = response.data.data.rules;
        console.log('📋 使用格式5解析: response.data.data.rules (axios包装)');
      }

      if (Array.isArray(backendFingerprints) && backendFingerprints.length > 0) {
        console.log(`✅ 成功加载 ${backendFingerprints.length} 条指纹规则到内存`);
        setAllFingerprints(backendFingerprints);
        setFilteredFingerprints(backendFingerprints); // 初始时显示全部

        // 设置分页信息
        setPagination(prev => ({
          ...prev,
          total: backendFingerprints.length,
          current: 1
        }));
      } else {
        console.log('后端暂无指纹数据');
        setAllFingerprints([]);
        setFilteredFingerprints([]);
        setPagination(prev => ({ ...prev, total: 0 }));
        message.info('暂无指纹规则，点击"新建指纹"开始创建');
      }
    } catch (error) {
      console.error('加载全部指纹失败:', error);
      message.error('加载指纹数据失败，请检查网络连接');
      setAllFingerprints([]);
      setFilteredFingerprints([]);
      setPagination(prev => ({ ...prev, total: 0 }));
    } finally {
      setIsLoaded(true);
      setLoading(false);
    }
  };



  const handleCreateFingerprint = () => {
    setEditingFingerprint(null);
    form.resetFields();
    setModalVisible(true);
  };

  const handleEditFingerprint = (fingerprint: Fingerprint) => {
    setEditingFingerprint(fingerprint);

    // 为表单格式化数据
    const formData = {
      ...fingerprint,
      // 将JSON字符串格式化为可读的JSON（用于编辑）
      rules: fingerprint.rules ? formatJsonForEdit(fingerprint.rules) : ''
    };

    form.setFieldsValue(formData);
    setModalVisible(true);
  };

  // 格式化JSON字符串供编辑使用
  const formatJsonForEdit = (jsonStr: string) => {
    try {
      const parsed = JSON.parse(jsonStr);
      return JSON.stringify(parsed, null, 2); // 格式化缩进
    } catch (error) {
      console.warn('JSON格式化失败，使用原始字符串:', error);
      return jsonStr;
    }
  };

  const handleDeleteFingerprint = async (id: number) => {
    try {
      console.log(`🗑️ 开始删除指纹记录，ID: ${id}`);

      // 先调用后端API删除 - 确保数据库操作成功
      const response = await apiService.fingerprintRecognition.deleteRule(parseInt(id.toString()));

      // 检查后端删除是否真正成功
      if (response && (response.success || response.status === 200)) {
        console.log(`✅ 后端删除成功，ID: ${id}`);

        // 同时从 allFingerprints 和 filteredFingerprints 中删除
        setAllFingerprints((prev: Fingerprint[]) => prev.filter(f => f.id !== id));
        setFilteredFingerprints((prev: Fingerprint[]) => prev.filter(f => f.id !== id));

        // 更新分页信息（总数减1）
        setPagination(prev => ({
          ...prev,
          total: Math.max(0, prev.total - 1)
        }));

      message.success('指纹删除成功');
        console.log(`✅ 前端状态已同步，删除指纹记录 ID: ${id}`);
      } else {
        console.error('后端删除返回失败状态:', response);
        message.error('删除指纹失败：服务器返回错误');
      }
    } catch (error) {
      console.error('删除指纹API调用失败:', error);
      message.error('删除指纹失败，请检查网络连接');
      // 删除失败时不修改前端状态，保持数据一致性
    }
  };

  const handleSaveFingerprint = async (values: any) => {
    try {
      // 验证和处理JSON规则格式
      let processedValues = { ...values };

      if (values.rules) {
        try {
          // 尝试解析JSON以验证格式
          const parsedRules = JSON.parse(values.rules);
          // 压缩JSON（移除格式化空格）用于存储
          processedValues.rules = JSON.stringify(parsedRules);
        } catch (jsonError) {
          console.error('JSON规则格式错误:', jsonError);
          message.error('识别规则JSON格式不正确，请检查语法');
          return;
        }
      }

      // 确保数字类型字段正确
      if (processedValues.priority) {
        processedValues.priority = parseInt(processedValues.priority);
      }

      console.log('提交的指纹数据:', processedValues);

      if (editingFingerprint) {
        console.log('开始更新指纹，ID:', editingFingerprint.id);
        const response = await apiService.fingerprintRecognition.updateRule(parseInt(editingFingerprint.id.toString()), processedValues);
        console.log('更新指纹API完整响应:', response);
        console.log('响应结构:', JSON.stringify(response, null, 2));

        // 检查多种可能的响应格式
        const isSuccess = response?.success || response?.data?.success || false;
        const responseMessage = response?.message || response?.data?.message || '未知状态';

        console.log('解析的成功状态:', isSuccess);
        console.log('解析的消息:', responseMessage);

        if (isSuccess) {
          message.success('指纹规则更新成功！');
          // 只重新加载单条记录，而不是整个列表
          await refreshSingleFingerprint(editingFingerprint.id);
        } else {
          console.error('更新指纹API返回错误:', response);
          message.error(`更新指纹失败: ${responseMessage}`);
          return;
        }
      } else {
        const response = await apiService.fingerprintRecognition.createRule(processedValues);
        console.log('创建指纹API响应:', response);

        if (response && response.success && response.data) {
          message.success('指纹创建成功');
          // 将新创建的指纹添加到内存中
          const newFingerprint = response.data;
          setAllFingerprints(prev => [newFingerprint, ...prev]);

          // 如果当前搜索条件匹配新规则，也添加到过滤结果中
          if (!searchText.trim() ||
              newFingerprint.name?.toLowerCase().includes(searchText.toLowerCase()) ||
              newFingerprint.category?.toLowerCase().includes(searchText.toLowerCase()) ||
              newFingerprint.description?.toLowerCase().includes(searchText.toLowerCase()) ||
              newFingerprint.author?.toLowerCase().includes(searchText.toLowerCase())) {
            setFilteredFingerprints(prev => [newFingerprint, ...prev]);
          }

          // 更新分页总数
          setPagination(prev => ({
            ...prev,
            total: prev.total + 1,
            current: 1  // 新建后跳到第一页显示新记录
          }));

          console.log(`✅ 新建指纹已添加到内存，ID: ${newFingerprint.id}`);
        } else {
          console.error('创建指纹API返回错误:', response);
          message.error(`创建指纹失败: ${response?.message || '未知错误'}`);
          return;
        }
      }
      setModalVisible(false);
      setEditingFingerprint(null);
      form.resetFields();
    } catch (error: any) {
      console.error('保存指纹失败:', error);
      console.error('错误详情:', {
        message: error?.message,
        response: error?.response,
        status: error?.response?.status,
        data: error?.response?.data
      });

      if (error?.response?.data) {
        message.error(`保存指纹失败: ${error.response.data.message || error.response.data.error || '未知错误'}`);
      } else {
        message.error(`保存指纹失败: ${error?.message || '网络错误，请重试'}`);
      }
    }
  };

  // 文件选择处理（不自动解析）
  const handleFileSelect = (file: File) => {
    console.log('📂 用户选择了文件:', file.name, '大小:', file.size, 'bytes');
    setSelectedFile(file);
    setFileAnalysis(null);
    setHasCheckedDuplicates(false);
    setImportStep('upload');
    console.log('✅ 文件选择状态已更新');
    return false; // 阻止自动上传
  };

  // 检测文件按钮 - 分析文件内容
  const handleAnalyzeFile = async () => {
    console.log('🔍 点击了检测文件按钮');
    console.log('📁 当前选择的文件:', selectedFile?.name);

    if (!selectedFile) {
      message.error('请先选择指纹文件');
      return;
    }

    try {
      console.log('📊 开始分析文件...');
      message.loading('正在分析文件...', 0);

      const text = await selectedFile.text();
      let parsedRules: any[] = [];

            // 检测文件类型并解析
      console.log('📂 文件名:', selectedFile.name, '文件内容预览:', text.substring(0, 200));

      // 处理YAML格式
      if (selectedFile.name.endsWith('.yaml') || selectedFile.name.endsWith('.yml')) {
        console.log('🔍 检测到YAML格式文件');
        try {
          parsedRules = parseYamlFingerprints(text);
          console.log('📋 YAML解析结果:', parsedRules);
        } catch (yamlError) {
          message.destroy();
          message.error('YAML文件格式错误，请检查文件语法');
          console.error('YAML解析错误:', yamlError);
          return;
        }
      }
      // 处理Go dismap格式
      else if (selectedFile.name.endsWith('.go') || text.includes('InStr{') || text.includes('ReqHttp{')) {
        console.log('🔍 检测到Go dismap格式文件');
        try {
          parsedRules = parseGoDismap(text);
          console.log('📋 Go dismap解析结果:', parsedRules);
        } catch (goError) {
          message.destroy();
          message.error('Go文件格式错误，请检查文件语法');
          console.error('Go解析错误:', goError);
          return;
        }
      }
      // 处理JSON格式
      else {
        try {
          const jsonData = JSON.parse(text);
          console.log('📋 解析的原始JSON数据:', jsonData);

        // 支持您目录中的各种格式
        if (Array.isArray(jsonData)) {
          // FingerprintHub格式：直接数组 [{name: "08cms", keyword: [...]}]
          parsedRules = jsonData;
        }
        // 🔥 支持自身导出的格式：{ success: true, data: [...], total: ..., message: ..., mode: ..., exported_at: ..., note: ... }
        else if (jsonData.success && jsonData.data && Array.isArray(jsonData.data)) {
          console.log('🔍 检测到自身导出的指纹格式');
          parsedRules = jsonData.data;
        }
        // 🔥 支持 active_fingerprint 格式：{"active_fingerprint": [{cms: "xxx", path: "/xxx", match: {...}}]}
        else if (jsonData.active_fingerprint && Array.isArray(jsonData.active_fingerprint)) {
          console.log('🔍 检测到 active_fingerprint 格式');
          parsedRules = jsonData.active_fingerprint;
        }
        // 🔥 支持 passive_fingerprint 格式
        else if (jsonData.passive_fingerprint && Array.isArray(jsonData.passive_fingerprint)) {
          console.log('🔍 检测到 passive_fingerprint 格式');
          parsedRules = jsonData.passive_fingerprint;
        }
        else if (jsonData.fingerprint && Array.isArray(jsonData.fingerprint)) {
          // 您的格式：{"fingerprint": [{cms: "致远OA", method: "keyword", keyword: [...]}]}
          parsedRules = jsonData.fingerprint;
        } else if (jsonData.rules && Array.isArray(jsonData.rules)) {
          // 标准格式：{"rules": [...]}
          parsedRules = jsonData.rules;
        } else if (jsonData.fingerprints && Array.isArray(jsonData.fingerprints)) {
          // 其他格式：{"fingerprints": [...]}
          parsedRules = jsonData.fingerprints;
        } else if (typeof jsonData === 'object') {
          // YAML转JSON或单个规则对象
          parsedRules = [jsonData];
        } else {
          parsedRules = [jsonData];
        }

          console.log('🔍 提取的规则数组:', parsedRules);
        } catch (parseError) {
          message.destroy();
          message.error('文件格式错误,请上传有效的JSON或YAML格式指纹文件');
          console.error('文件解析错误:', parseError);
          return;
        }
      }

      // 验证规则格式 - 支持多种字段名（增强版）
      const validRules = parsedRules.filter(rule => {
        if (!rule || typeof rule !== 'object') {
          console.log('❌ 规则无效：不是对象', rule);
          return false;
        }

        // 检查名称字段（根据您的指纹库格式）
        const hasName = rule.name ||                    // FingerprintHub格式
                       rule['名称'] ||                  // 🔥 自身导出的中文字段
                       rule.cms ||                      // 您的格式（finger.json, chunsou.json）
                       rule.fingerprint_name ||
                       rule.product ||
                       rule.title ||
                       rule.app ||
                       (rule.info && rule.info.name) || // Nuclei格式：info.name
                       (rule.info && rule.info.metadata && rule.info.metadata.product) || // Nuclei格式：info.metadata.product
                       rule.id;                         // Nuclei格式：id字段

        // 检查规则内容字段（根据您的指纹库格式）
        const hasRules = rule.keyword ||                // 您的格式主要字段
                        rule.favicon_hash ||            // FingerprintHub格式
                        rule.rules ||                   // 标准格式
                        rule['识别规则'] ||             // 🔥 自身导出的中文字段
                        rule.rule ||
                        rule.method ||                  // 您的格式有此字段
                        rule.header ||
                        (rule.body !== undefined && rule.body !== '') || // body可能是空字符串
                        (rule.path !== undefined) ||    // 🔥 active_fingerprint格式有path字段（可能是空字符串或"/"）
                        rule.status ||
                        rule.match ||                   // 🔥 active_fingerprint格式的match对象
                        rule.regex ||
                        rule.pattern ||
                        rule.content ||
                        rule.query ||
                        rule.param ||
                        rule.cookie ||
                        rule.response ||
                        rule.http ||                    // Nuclei格式：http数组
                        rule.matchers ||                // Nuclei格式：matchers
                        (rule.http && Array.isArray(rule.http)); // Nuclei格式检查

        console.log('🔍 规则验证详情:', {
          rule: Object.keys(rule),
          hasName: !!hasName,
          nameField: hasName,
          hasRules: !!hasRules,
          rulesField: Object.keys(rule).filter(key =>
            ['rules', 'rule', 'method', 'keyword', 'header', 'body', 'path', 'status',
             'match', 'regex', 'pattern', 'content', 'query', 'param', 'cookie', 'response'].includes(key)
          )
        });

        return hasName && hasRules;
      });

      if (validRules.length === 0) {
        message.destroy();
        console.log('❌ 未找到有效规则');
        console.log('📋 原始解析数据:', parsedRules);
        console.log('📋 解析数据样本 (前3条):', parsedRules.slice(0, 3));

        // 提供更详细的错误信息
        const sampleRule = parsedRules[0];
        let errorHint = '文件中没有找到有效的指纹规则。';

        if (sampleRule) {
          const keys = Object.keys(sampleRule);
          errorHint += `\n\n检测到字段: [${keys.join(', ')}]`;
          errorHint += `\n\n支持的格式:`;
          errorHint += `\n1. JSON格式: {"fingerprint": [{"cms": "名称", "keyword": [...]}]}`;
          errorHint += `\n2. FingerprintHub: [{"name": "名称", "keyword": [...]}]`;
          errorHint += `\n3. Nuclei模板: {"id": "...", "info": {...}, "http": [...]}`;
          errorHint += `\n4. YAML格式: "规则名:\n  body: 'keyword'\n  title: 'title'"`;
          errorHint += `\n5. Go dismap: {1, "名称", "body", "", InStr{"keyword"}}`;
          errorHint += `\n\n支持文件: .json, .yaml, .yml, .go`;
          errorHint += `\n名称字段: cms, name, id, info.name`;
          errorHint += `\n规则字段: keyword, favicon_hash, http, matchers, InStr`;
        }

        message.error(errorHint);
        return;
      }

      // 标准化规则格式 - 支持多种格式（增强版）
      const standardizedRules = validRules.map((rule, index) => {
        console.log(`🔄 标准化规则 ${index + 1}:`, rule);

        // 提取名称（支持所有格式，包括中文字段）
        const name = rule.name ||
                    rule['名称'] ||                     // 🔥 自身导出的中文字段
                    rule.fingerprint_name ||
                    rule.cms ||
                    rule.product ||
                    rule.title ||
                    rule.app ||
                    (rule.info && rule.info.name) ||
                    (rule.info && rule.info.metadata && rule.info.metadata.product) ||
                    rule.id ||
                    `规则_${index + 1}`;

        // 提取分类（支持中文字段）
        const category = rule.category ||
                        rule['分类'] ||                 // 🔥 自身导出的中文字段
                        rule.type ||
                        rule.classification ||
                        (rule.info && rule.info.tags && rule.info.tags.split(',')[0]) ||
                        'web_app';

        // 转换你的格式到标准格式
        let standardRule;

        // 🔥 自身导出的格式（中文字段）：直接使用，已经是标准化的
        if (rule['名称'] && rule['识别规则']) {
          console.log('🔍 检测到自身导出的中文字段格式，直接使用');
          standardRule = {
            name: rule['名称'],
            category: rule['分类'] || 'web_app',
            version: rule['版本'] || '',
            description: rule['描述'] || '',
            author: rule['作者'] || 'imported',
            references: rule['参考链接'] || '',
            rules: rule['识别规则'],  // 已经是JSON字符串
            priority: rule.priority || 5
          };
        }
        // 🔥 active_fingerprint格式：{"cms": "xxx", "path": "/xxx", "method": "GET", "match": {"status_code": [...], "keyword": [...], "location": "body", "match_type": "keyword"}}
        // 重要：status_code 和 keyword 是 AND 关系，必须同时满足！
        else if (rule.cms && rule.match && rule.path !== undefined) {
          console.log('🔍 检测到 active_fingerprint 格式');
          const match = rule.match;
          const keywords = Array.isArray(match.keyword) ? match.keyword : (match.keyword ? [match.keyword] : []);
          const statusCodes = Array.isArray(match.status_code) ? match.status_code : (match.status_code ? [match.status_code] : []);

          // 构建规则数组
          const ruleArray: any[] = [];

          // 🔥 关键修复：status_code 和 keyword 是 AND 关系
          // 创建一个复合规则，包含 status_code 条件
          if (keywords.length > 0) {
            const keywordRule: any = {
              type: match.location || 'body',
              method: match.match_type === 'regex' ? 'regex' : 'contains',
              content: keywords.join('|'),
              confidence: 0.8,
              path: rule.path || ''
            };

            // 如果有状态码要求，添加到规则中作为 AND 条件
            if (statusCodes.length > 0) {
              keywordRule.status_code = statusCodes.map(String).join('|');
            }

            ruleArray.push(keywordRule);
          } else if (statusCodes.length > 0) {
            // 只有状态码没有关键词的情况（较少见）
            ruleArray.push({
              type: 'status',
              method: 'contains',  // 🔥 修复：多个状态码用 contains 而不是 equals
              content: statusCodes.map(String).join('|'),
              confidence: 0.7,
              path: rule.path || ''
            });
          }

          // 如果没有任何规则，添加一个基于路径的默认规则
          if (ruleArray.length === 0 && rule.path) {
            ruleArray.push({
              type: 'body',
              method: 'contains',
              content: rule.cms,
              confidence: 0.5,
              path: rule.path
            });
          }

          standardRule = {
            name: rule.cms,
            category: category,
            version: rule.version || '',
            description: `主动探测指纹 - ${rule.method || 'GET'} ${rule.path || '/'}`,
            author: rule.author || 'imported',
            references: rule.references || '',
            rules: JSON.stringify(ruleArray),
            priority: rule.priority || 5
          };
        }
        else if (rule.cms && rule.keyword) {
          // Ehole格式：{"cms": "致远OA", "method": "keyword", "location": "body", "keyword": [...]}
          const keywords = Array.isArray(rule.keyword) ? rule.keyword : [rule.keyword];
          const keywordStr = keywords.join('|');

          // 🔥 正确映射 location 到 type
          let ruleType = 'body';
          if (rule.location === 'title') {
            ruleType = 'title';
          } else if (rule.location === 'header') {
            ruleType = 'header';
          }

          standardRule = {
            name: rule.cms,
            category: category,
            version: rule.version || '',
            description: `${rule.method || 'keyword'}检测 - ${rule.location || 'body'}位置`,
            author: rule.author || 'Ehole',
            references: rule.references || '',
            rules: JSON.stringify([{
              type: ruleType,
              method: rule.method === 'keyword' ? 'contains' : (rule.method === 'icon_hash' ? 'favicon' : rule.method || 'contains'),
              content: keywordStr,
              confidence: rule.confidence || 0.8,
              headers: rule.headers || null,
              path: rule.path || ''
            }]),
            priority: rule.priority || 5
          };
        } else if (rule.name && rule.keyword) {
          // FingerprintHub格式：{"name": "08cms", "keyword": [...], "favicon_hash": [...], "path": "/"}
          const keywords = Array.isArray(rule.keyword) ? rule.keyword : [rule.keyword];
          const faviconHash = Array.isArray(rule.favicon_hash) ? rule.favicon_hash : [];
          const rulePath = rule.path || '';

          // 组合规则
          const ruleArray: any[] = [];
          if (keywords.length > 0 && keywords[0]) {
            ruleArray.push({
              type: 'body',
              method: 'contains',
              content: keywords.join('|'),
              confidence: 0.8,
              path: rulePath  // 🔥 添加path字段
            });
          }
          if (faviconHash.length > 0 && faviconHash[0]) {
            ruleArray.push({
              type: 'favicon',
              method: 'hash',
              content: faviconHash.join('|'),
              confidence: 0.9,
              path: ''  // favicon不需要path
            });
          }

          standardRule = {
            name: rule.name,
            category: category,
            version: rule.version || '',
            description: `FingerprintHub指纹规则`,
            author: rule.author || 'FingerprintHub',
            references: rule.references || '',
            rules: JSON.stringify(ruleArray),
            priority: rule.priority || 3
          };
        } else if (rule.id && rule.info && rule.http) {
          // Nuclei格式：{"id": "...", "info": {...}, "http": [...]}
          const ruleArray: any[] = [];

          // 处理HTTP规则
          if (Array.isArray(rule.http)) {
            rule.http.forEach((httpRule: any) => {
              if (httpRule.matchers && Array.isArray(httpRule.matchers)) {
                httpRule.matchers.forEach((matcher: any) => {
                  // 🔥 处理 path，清理 {{BaseURL}} 格式
                  const cleanPath = (rawPath: string | string[] | undefined): string => {
                    if (!rawPath) return '';
                    let p = Array.isArray(rawPath) ? rawPath[0] : rawPath;
                    // 清理 {{BaseURL}} 格式，如 "{{BaseURL}}/" -> "/" 或 "{{BaseURL}}/admin" -> "/admin"
                    p = p.replace(/\{\{BaseURL\}\}/gi, '');
                    // 确保路径以 / 开头（如果不为空）
                    if (p && !p.startsWith('/')) p = '/' + p;
                    return p;
                  };

                  if (matcher.type === 'word' && matcher.words) {
                    const words = Array.isArray(matcher.words) ? matcher.words : [matcher.words];
                    // 保持原始数据，Unicode编码是有效的JSON
                    const cleanedWords = words;
                    ruleArray.push({
                      type: 'body',
                      method: 'contains',
                      content: cleanedWords.join('|'),
                      confidence: 0.8,
                      path: cleanPath(httpRule.path)
                    });
                  } else if (matcher.type === 'regex' && matcher.regex) {
                    const regexes = Array.isArray(matcher.regex) ? matcher.regex : [matcher.regex];
                    // 保持原始数据，Unicode编码是有效的JSON
                    const cleanedRegexes = regexes;
                    ruleArray.push({
                      type: 'body',
                      method: 'regex',
                      content: cleanedRegexes.join('|'),
                      confidence: 0.9,
                      path: cleanPath(httpRule.path)
                    });
                  } else if (matcher.type === 'status' && matcher.status) {
                    const statuses = Array.isArray(matcher.status) ? matcher.status : [matcher.status];
                    ruleArray.push({
                      type: 'status',
                      method: 'equals',
                      content: statuses.join('|'),
                      confidence: 0.7,
                      path: cleanPath(httpRule.path)
                    });
                  }
                });
              }
            });
          }

          // 确保ruleArray不为空
          if (ruleArray.length === 0) {
            ruleArray.push({
              type: 'body',
              method: 'contains',
              content: rule.id || name,
              confidence: 0.5,
              path: ''
            });
          }

          standardRule = {
            name: name,
            category: category,
            version: rule.info.version || '',
            description: rule.info.description || `Nuclei模板 - ${rule.info.severity || 'info'}`,
            author: rule.info.author || 'nuclei',
            references: rule.info.reference ? (Array.isArray(rule.info.reference) ? rule.info.reference.join(', ') : rule.info.reference) : '',
            rules: ruleArray, // 直接传递数组，让后端处理JSON序列化
            priority: rule.info.severity === 'high' ? 8 : (rule.info.severity === 'medium' ? 6 : 4)
          };
        } else if (rule.rules || rule.rule) {
          // 标准格式：已有rules字段
          standardRule = {
            name: name,
            category: category,
            version: rule.version || '',
            description: rule.description || `导入的指纹规则`,
            author: rule.author || 'imported',
            references: rule.references || '',
            rules: rule.rules || rule.rule, // 直接传递原始数据，让后端处理
            priority: rule.priority || 5
          };
        } else {
          // 其他格式：尝试提取关键信息并构建最小规则
          const content = rule.header || rule.body || rule.response || rule.regex || rule.pattern ||
                         rule.query || rule.param || rule.cookie || '';

          standardRule = {
            name: name,
            category: category,
            version: rule.version || '',
            description: rule.description || `自动转换的指纹规则`,
            author: rule.author || 'imported',
            references: rule.references || '',
            rules: JSON.stringify([{
              type: 'body',
              method: 'contains',
              content: String(content),
              confidence: 0.7
            }]),
            priority: rule.priority || 5
          };
        }

        console.log('✅ 标准化规则完成:', { original: rule, standardized: standardRule });
        return standardRule;
      });

      // 统计分类
      const categoryStats = standardizedRules.reduce((acc: any, rule) => {
        acc[rule.category] = (acc[rule.category] || 0) + 1;
        return acc;
      }, {});

      const analysis = {
        totalRules: standardizedRules.length,
        validRules: standardizedRules.length,
        invalidRules: parsedRules.length - standardizedRules.length,
        categories: categoryStats,
        fileName: selectedFile.name,
        fileSize: (selectedFile.size / 1024).toFixed(1) + ' KB'
      };

      message.destroy();
      message.success(`文件分析完成！找到 ${standardizedRules.length} 条有效指纹规则`);

      setImportedRules(standardizedRules);
      setFileAnalysis(analysis);
      setImportStep('preview');

    } catch (error) {
      message.destroy();
      message.error('文件分析失败');
      console.error('文件分析错误:', error);
    }
  };

  // 去重检测 - 检测完成后按钮变为智能合并
  const handleDuplicateCheck = async () => {
    if (hasCheckedDuplicates) {
      // 如果已经检测过，执行智能合并
      await handleSmartMerge();
      return;
    }

    try {
      setDetecting(true);
      message.loading('正在检测重复规则...', 0);

      console.log('开始去重检测，规则数量:', importedRules.length);

      const response = await apiService.fingerprintRecognition.checkDuplicates({
        rules: importedRules
      });

      console.log('去重检测API响应:', response);
      message.destroy();

      if (response && response.success) {
        const duplicates = response.data?.duplicates || [];
        const hasTimeout = response.data?.timeout;
        const fastMode = response.data?.fast_mode;

        setDuplicateRules(duplicates);
        setHasCheckedDuplicates(true);

        if (fastMode || response.data?.smart_mode) {
          message.info('建议直接导入。导入后可使用主页面的高性能去重功能，效率更高且功能更完善。');
        } else if (hasTimeout) {
          message.warning(`检测超时，已处理 ${response.data?.total_checked || 0} 条规则，发现 ${duplicates.length} 条重复。建议直接导入。`);
        } else if (duplicates.length > 0) {
          message.warning(`发现 ${duplicates.length} 条重复规则，请选择处理方式`);
          setImportStep('duplicate');
          return; // 跳过后面的成功提示
      } else {
          message.success('🎉 没有发现重复指纹！可以直接导入');
        }
        // 保持在预览状态，显示"直接导入"按钮
      } else {
        message.error('去重检测失败');
      }
    } catch (error) {
      message.destroy();
      message.error('去重检测失败');
      console.error('去重检测错误:', error);
    } finally {
      setDetecting(false);
    }
  };

  // 智能合并
  const handleSmartMerge = async () => {
    try {
      setMerging(true);
      message.loading('正在智能合并规则...', 0);

      // 🔥 导入场景：在前端合并待导入的规则
      // 因为这些规则还没有数据库ID，不能调用后端的smartMerge API

      // 1. 找出所有重复的规则名称
      const duplicateNames = new Set(duplicateRules.map((dup: any) => dup.name));

      // 2. 过滤掉重复的规则，只保留第一个
      const seenNames = new Set<string>();
      const mergedRules = importedRules.filter((rule: any) => {
        const name = rule.name;
        if (duplicateNames.has(name)) {
          // 如果是重复规则，只保留第一个
          if (seenNames.has(name)) {
            return false;
          }
          seenNames.add(name);
        }
        return true;
      });

      message.destroy();
      message.success(`智能合并完成，从 ${importedRules.length} 条合并为 ${mergedRules.length} 条规则`);

      // 直接导入合并后的规则
      await handleFinalImport(mergedRules);
    } catch (error) {
      message.destroy();
      message.error('智能合并失败');
      console.error('智能合并错误:', error);
    } finally {
      setMerging(false);
    }
  };

  // 最终导入
  const handleFinalImport = async (rules: any[]) => {
    try {
      setImportProgress(0);
      message.loading('正在导入指纹规则...', 0);

      const response = await apiService.fingerprintRecognition.batchImport({
        rules: rules
      });

      message.destroy();

      if (response && response.success) {
        const imported = response.data?.imported || rules.length;
        message.success(`成功导入 ${imported} 条指纹规则`);
        setImportModalVisible(false);
        resetImportState();
        loadAllFingerprints(); // 重新加载全部到内存
      } else {
        message.error(`导入失败: ${response?.message || '未知错误'}`);
      }
    } catch (error) {
      message.destroy();
      message.error('导入失败');
      console.error('导入错误:', error);
    }
  };

  // 重置导入状态
  const resetImportState = () => {
    setImportedRules([]);
    setDuplicateRules([]);
    setImportProgress(0);
    setImportStep('upload');
    setSelectedFile(null);
    setFileAnalysis(null);
    setHasCheckedDuplicates(false);
  };

  const pollImportProgress = async (taskId: string) => {
    const maxRetries = 30;
    let retries = 0;

    const poll = async () => {
      try {
        const response = await apiService.fingerprintRecognition.getImportProgress(taskId);
        console.log(`导入进度查询 ${retries + 1}:`, response.data);

        if (response.data && response.data.success) {
          const progress = response.data.data;

          if (progress.status === 'completed') {
            message.success(`导入完成！成功导入 ${progress.imported_count || 0} 条指纹`);
            loadAllFingerprints(); // 重新加载全部到内存
            return;
          } else if (progress.status === 'failed') {
            message.error(`导入失败: ${progress.error || '未知错误'}`);
            return;
          } else if (progress.status === 'running') {
            retries++;
            if (retries < maxRetries) {
              setTimeout(poll, 10000);
            } else {
              message.warning('导入任务超时，请手动刷新页面检查结果');
            }
          }
        }
      } catch (error) {
        console.error('查询导入进度失败:', error);
        retries++;
        if (retries < maxRetries) {
          setTimeout(poll, 10000);
        }
      }
    };

    setTimeout(poll, 5000);
  };

  // 🔥 新增：导出模式选择
  const handleExportFingerprints = () => {
    console.log('🔽 handleExportFingerprints 被调用');
    let modalInstance: any;

    const handleCleanExport = () => {
      console.log('📦 选择精简模式导出');
      modalInstance?.destroy();
      executeExport('clean');
    };

    const handleFullExport = () => {
      console.log('📦 选择完整模式导出');
      modalInstance?.destroy();
      executeExport('full');
    };

    // 🔥 使用 modal hook 而不是静态 Modal.info()
    modalInstance = modal.info({
      title: '选择导出模式',
      width: 500,
      closable: true,
      maskClosable: true,
      okButtonProps: { style: { display: 'none' } }, // 隐藏默认OK按钮
      content: (
        <div style={{ marginTop: '16px' }}>
          <Alert
            message="导出模式说明"
            description={
              <div>
                <p><strong>精简模式（推荐）</strong>：只导出核心字段，不含ID、时间戳等，适合重新导入和分享</p>
                <p><strong>完整模式</strong>：包含所有字段，适合完整备份</p>
                <p style={{ marginTop: '8px', color: '#999', fontSize: '12px' }}>
                  💡 两种模式都可以重新导入系统
                </p>
              </div>
            }
            type="info"
            showIcon
          />
          <div style={{ marginTop: '20px', display: 'flex', gap: '10px', justifyContent: 'flex-end' }}>
            <Button onClick={handleFullExport}>
              完整模式导出
            </Button>
            <Button type="primary" onClick={handleCleanExport}>
              精简模式导出
            </Button>
          </div>
        </div>
      ),
    });
  };

  // 执行导出
  const executeExport = async (mode: 'clean' | 'full') => {
    try {
      console.log('🔽 开始导出指纹规则，模式:', mode);

      // ✅ 使用 apiService 导出指纹规则，自动添加认证头
      // apiService.exportRules 已经返回了 response.data（即后端的完整JSON对象）
      const data = await apiService.fingerprintRecognition.exportRules(mode);
      console.log('📦 导出API响应:', data);

      // data 结构: { success: true, message: "...", data: [...], total: 100, ... }
      if (data && data.success) {
        // 创建下载 - 导出完整的响应数据
        const jsonStr = JSON.stringify(data, null, 2);
        const blob = new Blob([jsonStr], { type: 'application/json;charset=utf-8' });
        const downloadUrl = window.URL.createObjectURL(blob);
        const filename = mode === 'clean' ? 'fingerprint_rules_clean.json' : 'fingerprint_rules_full.json';

        // 🔥 改进的下载方式，兼容更多浏览器
        const link = document.createElement('a');
        link.style.display = 'none';
        link.href = downloadUrl;
        link.download = filename;
        link.setAttribute('download', filename);

        // 添加到 body 并触发点击
        document.body.appendChild(link);

        // 使用 setTimeout 确保 DOM 更新后再触发点击
        setTimeout(() => {
          link.click();
          // 清理
          setTimeout(() => {
            document.body.removeChild(link);
            window.URL.revokeObjectURL(downloadUrl);
          }, 100);
        }, 0);

        console.log('✅ 导出成功，文件已下载:', filename);
        message.success({
          content: (
            <div>
              <div>{data.message || '导出成功'}</div>
              <div style={{ fontSize: '12px', color: '#999', marginTop: '4px' }}>
                已导出 {data.total || 0} 个指纹规则
              </div>
            </div>
          ),
          duration: 5,
        });
      } else {
        console.error('❌ 导出失败，响应数据:', data);
        message.error('导出失败：' + (data?.message || '未知错误'));
      }
    } catch (error: any) {
      console.error('❌ 导出失败，错误详情:', error);
      console.error('错误响应:', error.response?.data);
      message.error('导出失败：' + (error.response?.data?.message || error.message || '请重试'));
    }
  };

  const handleDetectDuplicates = async () => {
    if (mainPageCheckedDuplicates) {
      // 如果已经检测过，执行智能合并
      await handleMergeDuplicates();
      return;
    }

    // 使用SSE进度条进行去重检测
    console.log('🔍 开始使用SSE进度条进行去重检测...');
    const taskId = `dedup-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`;
    setCurrentTaskId(taskId);
    setProgressTitle('指纹去重检测');
    setProgressModalVisible(true);
  };

  // 处理去重检测完成
  const handleDuplicateDetectionComplete = (data: any) => {
    console.log('✅ 去重检测完成:', data);
    const duplicates = data?.duplicates || [];

    setMainPageDuplicates(duplicates);
    setMainPageCheckedDuplicates(true);
    setProgressModalVisible(false);

    if (duplicates.length > 0) {
      message.success(`✅ 检测完成，发现 ${duplicates.length} 组重复指纹，点击智能合并处理`);
      } else {
      message.success('🎉 没有发现重复指纹！');
      setMainPageCheckedDuplicates(false);
    }
  };

  // 处理去重检测错误
  const handleDuplicateDetectionError = (error: string) => {
    console.error('❌ 去重检测失败:', error);
    setProgressModalVisible(false);
    message.error(`去重检测失败: ${error}`);
  };

  // 查看后台任务
  const handleViewBackgroundTask = (taskId: string) => {
    console.log(`👁️ 查看后台任务: ${taskId}`);
    setCurrentTaskId(taskId);
    setProgressTitle('指纹去重检测'); // 可以从任务中获取真实标题
    setProgressModalVisible(true);
  };

  // 最小化到后台
  const handleMinimizeToBackground = () => {
    console.log('⬇️ 最小化任务到后台');
    setProgressModalVisible(false);
    message.info('任务已在后台继续运行，点击右上角图标查看进度');
  };

  const handleMergeDuplicates = async () => {
    setMerging(true);
    try {
      console.log('🔧 开始智能合并（使用预检测数据）...', mainPageDuplicates.length, '组重复');
      // 使用统一的 smartMerge API
      const response = await apiService.fingerprintRecognition.smartMerge({
        rules: [],  // 空数组表示合并现有规则的重复
        duplicates: mainPageDuplicates  // 传入之前检测到的重复组
      });
      console.log('智能合并API响应:', response);

      if (response && response.success) {
        const mergedGroups = response.data?.merged_groups || 0;
        const deletedRules = response.data?.deleted_rules || 0;
        const processingTime = response.data?.processing_time || '';
        const efficiencyGain = response.data?.efficiency_gain || '';
        const rulesProcessed = response.data?.rules_processed || 0;

        // 显示详细的成功信息
        message.success(`🎉 智能合并完成！处理了 ${mergedGroups} 组重复，删除了 ${deletedRules} 条规则，用时 ${processingTime}，效率提升 ${efficiencyGain}`);

        console.log(`📊 合并统计: 处理${rulesProcessed}条相关规则，合并${mergedGroups}组，删除${deletedRules}条`);

        // 重置重复检测状态
        setMainPageCheckedDuplicates(false);
        setMainPageDuplicates([]);

        // 强制刷新指纹列表 - 无论删除了多少条都刷新
        console.log('🔄 开始刷新指纹列表...');
        await loadAllFingerprints(); // 重新加载全部到内存

        // 更新分页信息显示
        console.log(`📈 指纹数量变化: 预期减少${deletedRules}条规则`);
      } else {
        message.error('智能合并失败，请稍后重试');
      }
    } catch (error) {
      console.error('智能合并失败:', error);
      message.error('智能合并失败，请检查网络连接');
    } finally {
      setMerging(false);
    }
  };

  // 前端搜索过滤（在内存中进行）
  const handleSearch = (value: string) => {
    setSearchText(value);
    setPagination(prev => ({ ...prev, current: 1 })); // 搜索时重置到第一页

    if (!value.trim()) {
      // 没有搜索词，显示全部
      setFilteredFingerprints(allFingerprints);
      setPagination(prev => ({ ...prev, total: allFingerprints.length }));
    } else {
      // 在内存中进行搜索过滤
      const filtered = allFingerprints.filter(fp =>
        fp?.name?.toLowerCase().includes(value.toLowerCase()) ||
        fp?.category?.toLowerCase().includes(value.toLowerCase()) ||
        fp?.description?.toLowerCase().includes(value.toLowerCase()) ||
        fp?.author?.toLowerCase().includes(value.toLowerCase())
      );
      setFilteredFingerprints(filtered);
      setPagination(prev => ({ ...prev, total: filtered.length }));
      console.log(`🔍 搜索 "${value}" 找到 ${filtered.length} 条结果`);
    }
  };

  // 刷新单条指纹记录
  const refreshSingleFingerprint = async (fingerprintId: number) => {
    try {
      console.log(`🔄 刷新单条指纹记录，ID: ${fingerprintId}`);
      const response = await apiService.fingerprintRecognition.getRule(fingerprintId);

      if (response && response.success && response.data) {
        // 同时更新 allFingerprints 和 filteredFingerprints
        const updatedRule = response.data;

        setAllFingerprints(prev =>
          prev.map(fp => fp.id === fingerprintId ? updatedRule : fp)
        );

        setFilteredFingerprints(prev =>
          prev.map(fp => fp.id === fingerprintId ? updatedRule : fp)
        );

        console.log(`✅ 成功刷新指纹记录 ID: ${fingerprintId}`);
      } else {
        console.error('获取单条指纹记录失败:', response);
        message.warning('刷新单条记录失败，建议重新加载页面');
      }
    } catch (error) {
      console.error('刷新单条指纹记录出错:', error);
      message.warning('刷新单条记录失败，建议重新加载页面');
    }
  };

  const getCategoryColor = (category: string) => {
    const colors: Record<string, string> = {
      'web_server': 'blue',
      'web_app': 'green',
      'cms': 'orange',
      'database': 'purple',
      'framework': 'cyan',
      'middleware': 'magenta',
      'security': 'red'
    };
    return colors[category] || 'default';
  };

  const parseRules = (rulesInput: unknown) => {
    try {
      if (!rulesInput) return '未知';
      const rulesData =
        typeof rulesInput === 'string' ? JSON.parse(rulesInput) : rulesInput;

      // 如果是包含rules数组的对象（如您的指纹格式）
      if (rulesData.rules && Array.isArray(rulesData.rules)) {
        const types = rulesData.rules.map((rule: any) => rule.type).filter(Boolean);
        return types.length > 0 ? [...new Set(types)].join(', ') : '未知';
      }

      // 如果直接是规则数组
      if (Array.isArray(rulesData)) {
        const types = rulesData.map((rule: any) => rule.type).filter(Boolean);
        return types.length > 0 ? [...new Set(types)].join(', ') : '未知';
      }

      // 如果是单个规则对象
      if (rulesData.type) {
        return rulesData.type;
      }

      return '未知';
    } catch (error) {
      return '格式错误';
    }
  };

  const columns = [
    {
      title: '指纹名称',
      dataIndex: 'name',
      key: 'name',
      width: 160,
      render: (name: string) => (
        <span style={{ color: 'var(--primary)', fontWeight: 'bold' }}>{name}</span>
      ),
    },
    {
      title: '分类',
      dataIndex: 'category',
      key: 'category',
      width: 96,
      render: (category: string) => (
        <Tag color={getCategoryColor(category)}>{category}</Tag>
      ),
    },

    {
      title: '作者',
      dataIndex: 'author',
      key: 'author',
      width: 88,
      ellipsis: true,
    },
    {
      title: '规则类型',
      dataIndex: 'rules',
      key: 'rules',
      width: 88,
      render: (rules: unknown) => (
        <Tag color="geekblue">{parseRules(rules)}</Tag>
      ),
    },
    {
      title: '描述',
      dataIndex: 'description',
      key: 'description',
      ellipsis: true,
    },
    {
      title: '优先级',
      dataIndex: 'priority',
      key: 'priority',
      width: 70,
      render: (priority: number) => (
        <Tag color={priority > 5 ? 'red' : priority > 3 ? 'orange' : 'green'}>
          {priority}
        </Tag>
      ),
    },
    {
      title: '创建时间',
      dataIndex: 'created_at',
      key: 'created_at',
      width: 108,
      render: (time: string) => time?.split('T')[0] || '-',
    },
    {
      title: '操作',
      key: 'action',
      width: 104,
      render: (_: any, record: Fingerprint) => (
        <Space>
          <Button
            type="text"
            size="small"
            icon={<EditOutlined />}
            onClick={() => handleEditFingerprint(record)}
          />
          <Popconfirm
            title="确定删除此指纹？"
            onConfirm={() => handleDeleteFingerprint(record.id)}
          >
            <Button
              type="text"
              size="small"
              danger
              icon={<DeleteOutlined />}
            />
          </Popconfirm>
        </Space>
      ),
    },
  ];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: '100%', gap: '16px' }}>
      {/* 操作栏 */}
      <div style={{
        display: 'flex',
        justifyContent: 'space-between',
        alignItems: 'center',
        flexShrink: 0
      }}>
        <h2 style={{ color: 'var(--primary)', margin: 0 }}>
          指纹管理 ({pagination.total})
        </h2>
        <Space>
          <Search
            placeholder="搜索指纹名称、分类、描述或作者"
            value={searchText}
            onChange={(e) => setSearchText(e.target.value)}
            onSearch={handleSearch}
            style={{ width: 300 }}
            allowClear
          />
          <Button
            icon={<ImportOutlined />}
            onClick={() => {
              console.log('点击导入指纹按钮');
              setImportModalVisible(true);
              console.log('设置导入弹窗可见');
            }}
          >
            导入指纹
            </Button>
          <Button
            icon={<ExportOutlined />}
            onClick={handleExportFingerprints}
          >
            导出
          </Button>
          <Button
            icon={mainPageCheckedDuplicates ? <MergeCellsOutlined /> : <ScanOutlined />}
            loading={detecting || merging}
            onClick={handleDetectDuplicates}
          >
            {mainPageCheckedDuplicates ? '智能合并' : '去重检测'}
          </Button>
          <Button
            type="primary"
            icon={<PlusOutlined />}
            onClick={handleCreateFingerprint}
          >
            新建指纹
          </Button>
        </Space>
      </div>

      {/* 指纹表格 */}
      <div className="app-table-pane-body" style={{ flex: 1, overflow: 'hidden', display: 'flex', flexDirection: 'column' }}>
        <Table
          columns={columns}
          dataSource={filteredFingerprints}
          rowKey="id"
          loading={!isLoaded || loading}
          size="small"
          className="yokan-flex-table"
          tableLayout="fixed"
          pagination={{
            ...pagination,
            onChange: (page, pageSize) => {
              setPagination(prev => ({
                ...prev,
                current: page,
                pageSize: pageSize || prev.pageSize
              }));
            },
            onShowSizeChange: (current, size) => {
              setPagination(prev => ({
                ...prev,
                current: 1,
                pageSize: size
              }));
            }
          }}
        />
      </div>

      {/* 新建/编辑指纹模态框 */}
      <Modal
        title={editingFingerprint ? '编辑指纹' : '新建指纹'}
        open={modalVisible}
        onCancel={() => setModalVisible(false)}
        footer={null}
        width={600}
      >
        <Form
          form={form}
          layout="vertical"
          onFinish={handleSaveFingerprint}
          onFinishFailed={(errorInfo) => {
            console.error('表单验证失败:', errorInfo);
            message.error('请检查必填字段');
          }}
        >
          {/* 指纹名称和分类放在一行 */}
          <div style={{ display: 'flex', gap: '16px' }}>
            <Form.Item
              label="指纹名称"
              name="name"
              rules={[{ required: true, message: '请输入指纹名称' }]}
              style={{ flex: 1 }}
            >
              <Input placeholder="如：Apache HTTP Server" />
            </Form.Item>

            <Form.Item
              label="分类"
              name="category"
              rules={[{ required: true, message: '请选择分类' }]}
              style={{ flex: 1 }}
            >
              <Input placeholder="如：web_server, web_app, cms" />
            </Form.Item>
          </div>

          <Form.Item
            label="作者"
            name="author"
          >
            <Input placeholder="指纹规则作者" />
          </Form.Item>

          <Form.Item
            label="识别规则 (JSON格式)"
            name="rules"
            rules={[{ required: true, message: '请输入识别规则' }]}
          >
            <TextArea
              rows={6}
              placeholder={`规则示例：
[{
  "type": "header",
  "method": "contains",
  "content": "Apache",
  "confidence": 0.8
}]

或：
{
  "type": "body",
  "method": "regex",
  "content": "WordPress.*[0-9]+\\.[0-9]+",
  "confidence": 0.9
}`}
            />
          </Form.Item>

          <Form.Item
            label="描述"
            name="description"
          >
            <TextArea rows={1} placeholder="请输入指纹描述" />
          </Form.Item>

          <Form.Item
            label="优先级"
            name="priority"
            initialValue={1}
          >
            <Input
              placeholder="1-10，数字越大优先级越高"
              style={{ width: '100%' }}
            />
          </Form.Item>

          <div style={{ textAlign: 'right' }}>
            <Space>
              <Button onClick={() => setModalVisible(false)}>
                取消
              </Button>
              <Button
                type="primary"
                htmlType="submit"
              >
                {editingFingerprint ? '更新' : '创建'}
              </Button>
            </Space>
          </div>
        </Form>
      </Modal>

      {/* 导入指纹模态框 */}
      <Modal
        title={
          <div className="yokan-modal-title">
            <span>导入指纹规则</span>
            <small>JSON / YAML / EHole / FingerprintHub / 原始规则数组</small>
          </div>
        }
        open={importModalVisible}
        onCancel={() => {
          setImportModalVisible(false);
          resetImportState();
        }}
        footer={null}
        width={900}
        className="yokan-workbench-modal"
        destroyOnHidden
      >
        <div className="yokan-import-workbench">
          <div className="yokan-import-hero fingerprint">
            <div>
              <div className="yokan-import-kicker">FINGERPRINT IMPORT PIPELINE</div>
              <div className="yokan-import-title">先分析、再去重、最后导入</div>
              <div className="yokan-import-desc">
                兼容常见指纹库格式；原始规则数组会自动推断指纹名，避免导入后规则名称为空。
              </div>
            </div>
            <div className="yokan-import-badge">格式自识别</div>
          </div>

          <div className="yokan-import-steps">
            <div className={`yokan-import-step ${importStep === 'upload' ? 'active' : ''}`}>
              <strong>01 选择</strong>
              <span>读取指纹文件</span>
            </div>
            <div className={`yokan-import-step ${importStep === 'preview' ? 'active' : ''}`}>
              <strong>02 预览</strong>
              <span>确认解析结果</span>
            </div>
            <div className={`yokan-import-step ${importStep === 'duplicate' ? 'active' : ''}`}>
              <strong>03 去重</strong>
              <span>合并或跳过</span>
            </div>
          </div>

        {importStep === 'upload' && (
          <div className="yokan-import-panel">
              <Upload.Dragger
                beforeUpload={handleFileSelect}
                showUploadList={false}
                accept=".json,.yaml,.yml,.txt"
                multiple={false}
                className="yokan-dropzone"
              >
                <p className="ant-upload-drag-icon">
                  <ImportOutlined style={{ fontSize: '48px', color: 'var(--primary)' }} />
                </p>
                <p className="ant-upload-text yokan-dropzone-title">
                  点击或拖拽指纹文件到此区域选择
                </p>
                <p className="ant-upload-hint yokan-dropzone-hint">
                  支持 JSON、YAML、YML、TXT；选择后先本地解析预览，不会立刻写入数据库。
                </p>
              </Upload.Dragger>

            {selectedFile && (
              <div className="yokan-file-card">
                <div>
                  <div className="yokan-file-card-label">已选择文件</div>
                  <strong>{selectedFile.name}</strong>
                  <span>{(selectedFile.size / 1024).toFixed(1)} KB</span>
                </div>
                <Button
                  type="primary"
                  onClick={handleAnalyzeFile}
                >
                  检测文件
                </Button>
              </div>
            )}
          </div>
        )}

        {importStep === 'preview' && (
          <div className="yokan-import-panel">
            {/* 文件分析结果 */}
            {fileAnalysis && (
              <div className="yokan-analysis-card">
                <div className="yokan-import-panel-head">
                  <div>
                    <div className="yokan-import-panel-title">文件分析结果</div>
                    <div className="yokan-import-panel-subtitle">{fileAnalysis.fileName}</div>
                  </div>
                  <Tag color="blue">{fileAnalysis.fileSize}</Tag>
                </div>
                <div className="yokan-stat-grid">
                  <div className="yokan-stat-card"><span>总规则数</span><strong>{fileAnalysis.totalRules}</strong></div>
                  <div className="yokan-stat-card success"><span>已解析</span><strong>{importedRules.length}</strong></div>
                  <div className="yokan-stat-card warning"><span>重复</span><strong>{duplicateRules.length}</strong></div>
                </div>
                <div className="yokan-tag-cloud">
                    {Object.entries(fileAnalysis.categories).map(([category, count]) => (
                      <Tag key={category} color="blue" style={{ margin: '0 8px 8px 0' }}>
                        {category}: {count as number}
                      </Tag>
                    ))}
                </div>
              </div>
            )}

            <div className="yokan-import-panel-head">
              <div>
                <div className="yokan-import-panel-title">解析结果</div>
                <div className="yokan-import-panel-subtitle">共 {importedRules.length} 条指纹规则，导入前建议先做去重检测。</div>
              </div>
              <Space>
                <Button onClick={() => setImportStep('upload')}>
                  重新选择文件
                </Button>
                {!hasCheckedDuplicates ? (
                  <Button
                    type="primary"
                    loading={detecting}
                    onClick={handleDuplicateCheck}
                  >
                    去重检测
                  </Button>
                ) : duplicateRules.length > 0 ? (
                  <Button
                    type="primary"
                    loading={merging}
                    onClick={handleSmartMerge}
                  >
                    智能合并
                  </Button>
                ) : (
                  <Button
                    type="primary"
                    onClick={() => handleFinalImport(importedRules)}
                  >
                    直接导入
                  </Button>
                )}
              </Space>
            </div>

            <div className="yokan-table-card">
              <Table
                dataSource={importedRules}
                columns={[
                  { title: '指纹名称', dataIndex: 'name', key: 'name', width: 200 },
                  { title: '分类', dataIndex: 'category', key: 'category', width: 120 },
                  { title: '版本', dataIndex: 'version', key: 'version', width: 100 },
                  { title: '描述', dataIndex: 'description', key: 'description', ellipsis: true },
                  { title: '作者', dataIndex: 'author', key: 'author', width: 100 },
                  { title: '优先级', dataIndex: 'priority', key: 'priority', width: 80 },
                ]}
                pagination={{ defaultPageSize: 10, showSizeChanger: true }}
                size="small"
                rowKey={(record) => `${record.id || record.name || record.category || 'rule'}-${record.hash || record.rule_hash || record.priority || JSON.stringify(record.rules || record).slice(0, 80)}`}
              />
            </div>
          </div>
        )}

        {importStep === 'duplicate' && (
          <div className="yokan-import-panel">
            <Alert
              type="warning"
              showIcon
              message={`发现重复规则：${duplicateRules.length} 条`}
              description="可以跳过重复后只导入新规则，也可以使用智能合并保留更完整的规则集合。"
              style={{ marginBottom: 12 }}
            />
            <div className="yokan-import-panel-head">
              <div>
                <div className="yokan-import-panel-title">重复规则处理</div>
                <div className="yokan-import-panel-subtitle">相似度越高越建议合并或跳过。</div>
              </div>
              <Space>
                <Button onClick={() => setImportStep('preview')}>
                  返回预览
                </Button>
                <Button onClick={() => handleFinalImport(importedRules.filter(rule =>
                  !duplicateRules.some(dup => dup.name === rule.name)
                ))}>
                  跳过重复，仅导入新规则
                </Button>
                <Button
                  type="primary"
                  loading={merging}
                  onClick={handleSmartMerge}
                >
                  智能合并
                </Button>
              </Space>
            </div>

            <div className="yokan-table-card">
              <Table
                dataSource={duplicateRules}
                columns={[
                  { title: '指纹名称', dataIndex: 'name', key: 'name', width: 200 },
                  { title: '分类', dataIndex: 'category', key: 'category', width: 120 },
                  { title: '冲突类型', dataIndex: 'conflict_type', key: 'conflict_type', width: 120,
                    render: (type) => (
                      <Tag color={type === 'exact' ? 'red' : 'orange'}>
                        {type === 'exact' ? '完全重复' : '相似规则'}
                      </Tag>
                    )
                  },
                  { title: '相似度', dataIndex: 'similarity', key: 'similarity', width: 80,
                    render: (similarity) => `${Math.round(similarity * 100)}%`
                  },
                  { title: '操作建议', dataIndex: 'suggestion', key: 'suggestion', ellipsis: true },
                ]}
                pagination={{ defaultPageSize: 10, showSizeChanger: true }}
                size="small"
                rowKey={(record) => `${record.id || record.name || record.conflict_type || 'duplicate'}-${record.similarity ?? ''}-${JSON.stringify(record.rules || record).slice(0, 80)}`}
              />
            </div>
          </div>
        )}

        {importProgress > 0 && (
          <div style={{ marginTop: 16 }}>
            <Progress
              percent={importProgress}
              status="active"
              strokeColor="var(--primary)"
            />
          </div>
        )}
        </div>
      </Modal>

      {/* 实时进度模态框 - 使用fetch + ReadableStream支持自定义请求头认证 */}
      <ProgressModal
        visible={progressModalVisible}
        taskId={currentTaskId}
        title={progressTitle}
        url={`${getApiBaseUrl()}/fingerprint/rules/check-duplicates-progress?task_id=${currentTaskId}`}
        onComplete={handleDuplicateDetectionComplete}
        onError={handleDuplicateDetectionError}
        onCancel={() => setProgressModalVisible(false)}
        onMinimize={handleMinimizeToBackground}
      />

      {/* 后台任务指示器 */}
      <BackgroundTaskIndicator
        onViewTask={handleViewBackgroundTask}
      />
    </div>
  );
}

// ==== 解析函数 ====

// 清理字符串中的转义字符和特殊编码
function cleanSpecialChars(str: string): string {
  return String(str)
    .replace(/\\u003c/g, '<')
    .replace(/\\u003e/g, '>')
    .replace(/\\u0026/g, '&')
    .replace(/\\u0027/g, "'")
    .replace(/\\u0022/g, '"')
    .replace(/\\u002f/g, '/')
    .replace(/\\u003d/g, '=')
    .replace(/\\u003a/g, ':')
    .replace(/\\u002d/g, '-')
    .replace(/\\u005f/g, '_')
    .replace(/\\\\/g, '\\')
    .replace(/\\"/g, '"')
    .replace(/\\'/g, "'");
}

// 解析YAML格式指纹文件
function parseYamlFingerprints(yamlText: string): any[] {
  const rules: any[] = [];
  const lines = yamlText.split('\n');
  let currentRule: any = null;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();

    if (line && !line.startsWith('#') && !line.startsWith('//')) {
      // 新规则开始（没有缩进的行）
      if (!line.startsWith(' ') && !line.startsWith('\t') && line.includes(':')) {
        // 保存上一个规则
        if (currentRule && currentRule.name) {
          rules.push(currentRule);
        }

        // 开始新规则
        const ruleName = line.split(':')[0].trim();
        currentRule = {
          name: ruleName,
          cms: ruleName,
          method: 'keyword',
          location: 'body',
          keyword: [],
          iconhash: null
        };
      }
      // 规则属性（有缩进的行）
      else if (currentRule && (line.startsWith(' ') || line.startsWith('\t'))) {
        if (line.includes('body:')) {
          const bodyContent = line.split('body:')[1].trim().replace(/['"]/g, '');
          // 处理 || 分隔的多个关键词
          const keywords = bodyContent.split('||').map(k => k.trim()).filter(k => k);
          currentRule.keyword.push(...keywords);
          currentRule.location = 'body';
        } else if (line.includes('title:')) {
          const titleContent = line.split('title:')[1].trim().replace(/['"]/g, '');
          currentRule.keyword.push(titleContent);
          currentRule.location = 'title';
        } else if (line.includes('header:')) {
          const headerContent = line.split('header:')[1].trim().replace(/['"]/g, '');
          currentRule.keyword.push(headerContent);
          currentRule.location = 'header';
        } else if (line.includes('iconhash:')) {
          const iconhash = line.split('iconhash:')[1].trim().replace(/['"]/g, '');
          currentRule.iconhash = iconhash;
          currentRule.method = 'icon_hash';
        }
      }
    }
  }

  // 添加最后一个规则
  if (currentRule && currentRule.name) {
    rules.push(currentRule);
  }

  return rules;
}

// 解析Go dismap格式
function parseGoDismap(goText: string): any[] {
  const rules: any[] = [];
  const lines = goText.split('\n');

  for (const line of lines) {
    const trimmedLine = line.trim();

    // 匹配Go结构体格式: {1, "Name", "body", "", InStr{"keyword", "", ""}, ReqHttp{"", "", nil, ""}}
    const goMatch = trimmedLine.match(/\{(\d+),\s*"([^"]+)",\s*"([^"]*)",\s*"[^"]*",\s*InStr\{"([^"]*)",\s*"[^"]*",\s*"([^"]*)"\}/);

    if (goMatch) {
      const [, priority, name, location, keyword, iconhash] = goMatch;

      const rule: any = {
        cms: name,
        name: name,
        method: iconhash ? 'icon_hash' : 'keyword',
        location: location || 'body',
        keyword: [],
        priority: parseInt(priority) || 1
      };

      // 处理关键词
      if (keyword) {
        // 处理括号和管道符分隔的关键词
        const cleanKeyword = keyword.replace(/[()]/g, '');
        const keywords = cleanKeyword.split('|').map(k => k.trim()).filter(k => k);
        rule.keyword = keywords;
      }

      // 处理图标哈希
      if (iconhash) {
        rule.iconhash = iconhash;
        rule.method = 'icon_hash';
      }

      rules.push(rule);
    }
  }

  return rules;
}
