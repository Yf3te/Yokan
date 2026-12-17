'use client';

import React, { useState, useEffect, useCallback } from 'react';
import { usePersistentStateEx } from '@/hooks/usePersistentState';
import { useGlobalRequest } from '@/hooks/useGlobalRequest';
import { 
  Tabs, 
  Form, 
  Input, 
  Button, 
  Table, 
  Select, 
  Space, 
  App,
  Tag,
  Card,
  Row,
  Col,
  Checkbox,
  Typography,
  Statistic,
  Badge,
  Modal,
  Slider,
  Switch,
  Tooltip,
  Collapse,
  Avatar
} from 'antd';
import { 
  SearchOutlined,
  GlobalOutlined,
  EyeOutlined,
  AimOutlined,
  ExportOutlined,
  ClearOutlined,
  SettingOutlined,
  DatabaseOutlined,
  HistoryOutlined,
  BugOutlined,
  CopyOutlined,
  ThunderboltOutlined
} from '@ant-design/icons';
import apiService from '../api/apiService';
import { AppPageShell } from '@/components/layout/AppPageShell';

const { Option } = Select;
const { Title, Text } = Typography;
const { Panel } = Collapse;

// 产品图标映射 - 用于搜索结果显示
const PRODUCT_ICONS: Record<string, { icon: string; color: string }> = {
  // API相关
  'swagger': { icon: '📋', color: '#85ea2d' },
  'graphql': { icon: '◈', color: '#e535ab' },
  'api': { icon: '🔌', color: '#1890ff' },
  // Spring生态
  'spring': { icon: '🍃', color: '#6db33f' },
  'actuator': { icon: '⚡', color: '#6db33f' },
  'druid': { icon: '🐲', color: '#1890ff' },
  'nacos': { icon: '🔧', color: '#2f54eb' },
  // 中间件
  'tomcat': { icon: '🐱', color: '#f5820d' },
  'nginx': { icon: '🟢', color: '#009639' },
  'apache': { icon: '🪶', color: '#d22128' },
  'jenkins': { icon: '🎩', color: '#d33833' },
  'jboss': { icon: '🦬', color: '#cc0000' },
  'wildfly': { icon: '🔥', color: '#ff6600' },
  'weblogic': { icon: '🔴', color: '#f80000' },
  'solr': { icon: '🔍', color: '#d9411e' },
  // 数据库
  'redis': { icon: '🔴', color: '#dc382d' },
  'mongodb': { icon: '🍃', color: '#47a248' },
  'mysql': { icon: '🐬', color: '#4479a1' },
  'postgresql': { icon: '🐘', color: '#336791' },
  'elasticsearch': { icon: '🔎', color: '#fed10a' },
  'kibana': { icon: '📊', color: '#e8478b' },
  'phpmyadmin': { icon: '🗄️', color: '#6c78af' },
  // CMS
  'wordpress': { icon: '📝', color: '#21759b' },
  'drupal': { icon: '💧', color: '#0678be' },
  'joomla': { icon: '🔷', color: '#5091cd' },
  'thinkphp': { icon: '🧠', color: '#6b7280' },
  // 运维
  'zabbix': { icon: '📈', color: '#d40000' },
  'grafana': { icon: '📉', color: '#f46800' },
  'prometheus': { icon: '🔥', color: '#e6522c' },
  '宝塔': { icon: '🗼', color: '#20a53a' },
  'bt': { icon: '🗼', color: '#20a53a' },
  // 泄露
  'git': { icon: '📦', color: '#f05032' },
  'svn': { icon: '📁', color: '#809cc9' },
  'env': { icon: '⚙️', color: '#ecd53f' },
  // 默认
  'default': { icon: '🌐', color: '#8c8c8c' }
};

// 根据产品名获取图标
const getProductIcon = (product: string, title: string, server: string): { icon: string; color: string } => {
  const searchText = `${product} ${title} ${server}`.toLowerCase();
  
  for (const [key, value] of Object.entries(PRODUCT_ICONS)) {
    if (key !== 'default' && searchText.includes(key.toLowerCase())) {
      return value;
    }
  }
  return PRODUCT_ICONS['default'];
};

// Nday指纹库类型定义
interface NdayFingerprint {
  name: string;
  keywords: string[];
  fofa: string;
  hunter: string;
  quake: string;
  risk: 'critical' | 'high' | 'medium' | 'low';
  description: string;
}

interface NdayCategory {
  name: string;
  icon: string;
  color: string;
  fingerprints: NdayFingerprint[];
}

interface NdayFingerprintData {
  categories: NdayCategory[];
}

interface SearchResult {
  id: string;
  url: string;
  host: string;
  title: string;
  ip: string;
  port: number;
  domain: string;
  protocol: string;
  server: string;
  country: string;
  region: string;
  city: string;
  as_organization: string;
  as_number: string;
  banner: string;
  cert: string;
  fid: string;
  structinfo: string;
  os: string;
  product: string;
  lastupdatetime: string;
  engine: string;
}

// 全局数据修复工具
const repairSearchResults = (rawData: any, engine: string): SearchResult[] => {
  console.log(`🛠️ 启动数据修复工具 for ${engine}:`, rawData?.length || 0, '条原始数据');
  
  if (!rawData || !Array.isArray(rawData)) return [];
  
  // 检查数据质量
  const sampleSize = Math.min(rawData.length, 10);
  const sampleData = rawData.slice(0, sampleSize);
  console.log('🛠️ 数据质量检查 - 前', sampleSize, '条样本:', sampleData);
  
  const hasValidData = sampleData.some((item: any) => {
    if (!item || typeof item !== 'object') return false;
    const keys = Object.keys(item);
    return keys.length > 0 && keys.some(key => 
      item[key] !== null && item[key] !== undefined && item[key] !== ''
    );
  });
  
  console.log('🛠️ 是否包含有效数据:', hasValidData);
  
  if (!hasValidData) {
    // 如果都是空对象，创建基础显示数据
    console.log('🛠️ 检测到空对象数组，创建基础显示数据');
    const displayCount = Math.min(rawData.length, 100);
    return Array.from({ length: displayCount }, (_, index) => ({
      id: `${engine}-empty-${index}`,
      url: '',
      host: `${engine}-result-${index + 1}`,
      title: `${engine.toUpperCase()} 搜索结果 #${index + 1}`,
      ip: '',
      port: 80,
      domain: '',
      protocol: 'http',
      server: '',
      country: '',
      region: '',
      city: '',
      as_organization: '',
      as_number: '',
      banner: `来自 ${engine.toUpperCase()} 的搜索结果，索引: ${index + 1}`,
      cert: '',
      fid: '',
      structinfo: '',
      os: '',
      product: '',
      lastupdatetime: '',
      engine: engine
    }));
  }
  
  // 处理有效数据
  return rawData
    .filter((item: any) => {
      if (!item || typeof item !== 'object') return false;
      const keys = Object.keys(item);
      return keys.length > 0;
    })
    .map((item: any, index: number) => ({
      id: `${engine}-repair-${index}`,
      url: extractField(item, ['url', 'link', 'website']) || '',
      host: extractField(item, ['host', 'hostname', 'domain']) || `host-${index}`,
      title: extractField(item, ['title', 'name', 'service', 'banner']) || `${engine} 结果 ${index + 1}`,
      ip: extractField(item, ['ip', 'address']) || '',
      port: item.port || 80,
      domain: extractField(item, ['domain', 'host']) || '',
      protocol: extractField(item, ['protocol', 'scheme']) || 'http',
      server: extractField(item, ['server', 'service']) || '',
      country: extractField(item, ['country']) || '',
      region: extractField(item, ['region', 'state']) || '',
      city: extractField(item, ['city']) || '',
      as_organization: extractField(item, ['as_organization', 'org']) || '',
      as_number: extractField(item, ['as_number', 'asn']) || '',
      banner: extractField(item, ['banner', 'service_banner']) || '',
      cert: extractField(item, ['cert', 'certificate']) || '',
      fid: item.fid || '',
      structinfo: item.structinfo || '',
      os: extractField(item, ['os']) || '',
      product: extractField(item, ['product', 'service_name']) || '',
      lastupdatetime: extractField(item, ['lastupdatetime', 'last_update_time', 'updated_at']) || '',
      engine: engine
    }));
};

const extractField = (obj: any, fieldNames: string[]): string => {
  if (!obj || typeof obj !== 'object') return '';
  
  for (const name of fieldNames) {
    if (obj[name] && obj[name] !== '') {
      return String(obj[name]);
    }
  }
  return '';
};

const getSafeFofaFields = (fields: string[]) => {
  const currentFields = fields.filter(field => field !== 'url');
  return currentFields.length > 0 ? currentFields.join(',') : 'title,ip,port,domain,protocol';
};

export default function SearchEnginesPage() {
  const { message } = App.useApp();
  const [activeKey, setActiveKey] = usePersistentStateEx<string>(
    'yokan:search-engines:activeKey', 'fofa', { driver: 'indexeddb', debounceMs: 0 }
  );
  const [localLoading, setLocalLoading] = useState(false);
  const { loading: searchRequestLoading, fire: fireSearchRequest, setCallbacks: setSearchCallbacks } = useGlobalRequest('search-engines:search');
  const { loading: pageRequestLoading, fire: firePageRequest, setCallbacks: setPageCallbacks } = useGlobalRequest('search-engines:page');
  const loading = localLoading || searchRequestLoading || pageRequestLoading;

  // 每个搜索引擎独立的结果状态
  const [searchResults, setSearchResults] = usePersistentStateEx<{
    fofa: SearchResult[];
    hunter: SearchResult[];
    quark: SearchResult[];
    shodan: SearchResult[];
  }>(
    'yokan:search-engines:results',
    { fofa: [], hunter: [], quark: [], shodan: [] },
    { driver: 'indexeddb', debounceMs: 500, compress: true }
  );

  // 每个搜索引擎的字段选择状态
  const [selectedFields, setSelectedFields] = usePersistentStateEx<{
    fofa: string[];
    hunter: string[];
    quark: string[];
    shodan: string[];
  }>(
    'yokan:search-engines:selectedFields',
    {
      fofa: ['url', 'title', 'host', 'ip', 'port', 'domain', 'protocol'],
      hunter: ['url', 'title', 'host', 'ip', 'port', 'domain', 'protocol'],
      quark: ['url', 'title', 'host', 'ip', 'port', 'domain', 'protocol'],
      shodan: ['url', 'title', 'host', 'ip', 'port', 'domain', 'protocol']
    },
    { driver: 'indexeddb', debounceMs: 200 }
  );

  // 分页状态
  const [pagination, setPagination] = useState({
    current: 1,
    pageSize: 100,
  });

  // 每个搜索引擎的总数
  const [totalCounts, setTotalCounts] = usePersistentStateEx<{
    fofa: number;
    hunter: number;
    quark: number;
    shodan: number;
  }>(
    'yokan:search-engines:totalCounts',
    { fofa: 0, hunter: 0, quark: 0, shodan: 0 },
    { driver: 'indexeddb', debounceMs: 200 }
  );

  // 每个搜索引擎的当前查询参数（用于翻页和导出）
  const [currentQueries, setCurrentQueries] = usePersistentStateEx<{
    fofa: string;
    hunter: string;
    quark: string;
    shodan: string;
  }>(
    'yokan:search-engines:currentQueries',
    { fofa: '', hunter: '', quark: '', shodan: '' },
    { driver: 'indexeddb', debounceMs: 200 }
  );

  // 每个搜索引擎的当前页码（用于服务端分页）
  const [currentPages, setCurrentPages] = usePersistentStateEx<{
    fofa: number;
    hunter: number;
    quark: number;
    shodan: number;
  }>(
    'yokan:search-engines:currentPages',
    { fofa: 1, hunter: 1, quark: 1, shodan: 1 },
    { driver: 'indexeddb', debounceMs: 200 }
  );

  // 导出状态
  const [exporting, setExporting] = useState(false);
  const [exportModalVisible, setExportModalVisible] = useState(false);
  const [exportCount, setExportCount] = useState(10000);

  // FOFA全量搜索开关（默认false，只搜索1年内数据）
  const [fofaFullSearch, setFofaFullSearch] = useState(false);

  // 页面跳转输入
  const [jumpPage, setJumpPage] = useState<number>(1);
  
  const [forms] = Form.useForm();
  const engineLabelMap: Record<string, string> = {
    fofa: 'FOFA',
    hunter: 'Hunter',
    quark: 'Quake',
    shodan: 'Shodan',
    syntax: '语法',
  };

  // 加载全局配置
  const loadGlobalConfig = async () => {
    try {
      const response = await apiService.settings.getGlobalConfig();
      console.log('🔍 搜索引擎页面 - 获取全局配置响应:', response);
      
      // 解析配置数据，支持多种响应格式
      let config = null;
      
      // 格式1: response.data.data.info_gathering
      if (response.data && response.data.data && response.data.data.info_gathering) {
        config = response.data.data.info_gathering;
        console.log('✅ 从 response.data.data.info_gathering 读取配置');
      }
      // 格式2: response.data.info_gathering
      else if (response.data && response.data.info_gathering) {
        config = response.data.info_gathering;
        console.log('✅ 从 response.data.info_gathering 读取配置');
      }
      // 格式3: response.info_gathering
      else if (response.info_gathering) {
        config = response.info_gathering;
        console.log('✅ 从 response.info_gathering 读取配置');
      }
      // 格式4: 直接返回的配置对象
      else if (response.data) {
        config = response.data;
        console.log('✅ 从 response.data 读取配置');
      }
      
      if (config) {
        console.log('📋 解析后的配置:', config);
        return config;
      } else {
        console.warn('⚠️ 未找到有效配置，返回空对象');
        return {};
      }
    } catch (error) {
      console.error('❌ 加载配置失败:', error);
      return {};
    }
  };

  // 获取当前活动引擎的结果
  const getCurrentResults = () => {
    const results = searchResults[activeKey as keyof typeof searchResults] || [];
    console.log(`🔍 获取${activeKey}当前结果:`, results.length, '条');
    return results;
  };

  // 数据修复和验证函数
  const fixAndValidateResults = (rawResults: any[], engine: string): SearchResult[] => {
    console.log(`🔧 开始修复${engine}数据:`, rawResults.length, '条原始数据');
    
    const fixedResults = rawResults
      .filter((item: any) => {
        // 过滤空对象和无效数据
        if (!item || typeof item !== 'object') return false;
        const keys = Object.keys(item);
        return keys.length > 0;
      })
      .map((item: any, index: number) => {
        // 尝试从多个可能的字段名获取数据
        const getField = (fieldNames: string[]) => {
          for (const name of fieldNames) {
            if (item[name] !== undefined && item[name] !== null && item[name] !== '') {
              return item[name];
            }
          }
          return '';
        };

        return {
          id: item.id || `${engine}-${index}`,
          url: getField(['url', 'link', 'website']),
          host: getField(['host', 'hostname', 'domain']),
          title: getField(['title', 'name', 'service', 'banner']),
          ip: getField(['ip', 'address', 'host']),
          port: item.port || 80,
          domain: getField(['domain', 'host', 'hostname']),
          protocol: getField(['protocol', 'scheme']) || 'http',
          server: getField(['server', 'service', 'product']),
          country: getField(['country', 'location', 'geo_country']),
          region: getField(['region', 'state', 'geo_region']),
          city: getField(['city', 'geo_city']),
          as_organization: getField(['as_organization', 'org', 'organization']),
          as_number: getField(['as_number', 'asn']),
          banner: getField(['banner', 'service_banner']),
          cert: getField(['cert', 'certificate']),
          fid: item.fid || '',
          structinfo: item.structinfo || '',
          os: getField(['os', 'operating_system']),
          product: getField(['product', 'service_name', 'software']),
          lastupdatetime: getField(['lastupdatetime', 'last_update_time', 'updated_at']),
          engine: engine
        };
      })
      .filter((result: SearchResult) => {
        // 确保至少有一个有用的字段
        return result.title || result.ip || result.host || result.domain || result.url;
      });

    console.log(`🔧 修复完成: ${fixedResults.length} 条有效数据`);
    if (fixedResults.length > 0) {
      console.log(`🔧 修复后示例:`, fixedResults[0]);
    }
    
    return fixedResults;
  };

  // 更新指定引擎的搜索结果
  const updateEngineResults = (engine: string, results: SearchResult[]) => {
    console.log(`🔄 准备更新${engine}搜索结果:`, results.length, '条');
    
    // 应用数据修复
    const fixedResults = fixAndValidateResults(results, engine);
    
    console.log(`🔄 修复后准备更新:`, fixedResults.length, '条');
    if (fixedResults.length > 0) {
      console.log(`🔄 第一条结果示例:`, fixedResults[0]);
    }
    
    setSearchResults(prev => {
      const newState = {
        ...prev,
        [engine as keyof typeof searchResults]: fixedResults
      };
      console.log(`🔄 更新后的${engine}状态:`, newState[engine as keyof typeof searchResults].length, '条');
      return newState;
    });
  };

  // 清空当前引擎结果
  const handleClearResults = () => {
    updateEngineResults(activeKey, []);
    setPagination({ current: 1, pageSize: 100 }); // 重置分页
    message.success(`${activeKey.toUpperCase()}结果已清空`);
  };

  // 执行搜索
  const handleSearch = async (engine: string, values: any) => {
    setLocalLoading(true);
    setPagination({ current: 1, pageSize: 100 }); // 重置分页到第一页
    console.log(`🔍 开始${engine.toUpperCase()}搜索:`, values);
    
    try {
      // 重新加载配置以获取最新的API密钥
      const currentConfig = await loadGlobalConfig();
      console.log('🔍 当前配置:', currentConfig);
      
      let response;
      
      switch (engine) {
        case 'fofa':
          // 配置已经是 info_gathering 层级，直接读取
          const fofaConfig = currentConfig?.fofa || {};
          console.log('🔍 FOFA配置:', fofaConfig);
          const fieldsStr = getSafeFofaFields(selectedFields.fofa);
          console.log('🔍 FOFA查询字段:', fieldsStr);
          
          // 保存当前查询
          setCurrentQueries(prev => ({ ...prev, fofa: values.query }));
          setCurrentPages(prev => ({ ...prev, fofa: 1 }));
          
          // 分页查询：只获取当前页数据
          response = await apiService.searchEngines.fofa({
            query: values.query,
            size: 100,  // 每页100条
            page: 1,    // 第一页
            full: false, // 分页模式
            full_search: fofaFullSearch, // 全量搜索（搜索全部历史数据，而非仅1年内）
            fields: fieldsStr,
            api_key: fofaConfig.api_key || '',
            api_email: fofaConfig.email || fofaConfig.api_email || ''
          });
          break;
        case 'hunter':
          const hunterConfig = currentConfig?.hunter || {};
          console.log('🔍 Hunter配置:', hunterConfig);
          console.log('🔍 Hunter查询:', values.query);
          
          // 保存当前查询
          setCurrentQueries(prev => ({ ...prev, hunter: values.query }));
          setCurrentPages(prev => ({ ...prev, hunter: 1 }));
          
          // 分页查询：每页100条
          response = await apiService.searchEngines.hunter({
            query: values.query,
            page: 1,
            page_size: 100,
            api_key: hunterConfig.api_key || ''
          });
          break;
        case 'quark':
          const quarkConfig = currentConfig?.quark || {};
          console.log('🔍 Quark配置:', quarkConfig);
          console.log('🔍 Quark查询:', values.query);
          
          // 保存当前查询
          setCurrentQueries(prev => ({ ...prev, quark: values.query }));
          setCurrentPages(prev => ({ ...prev, quark: 1 }));
          
          // 分页查询：每页100条
          response = await apiService.searchEngines.quark({
            query: values.query,
            page: 1,
            size: 100,
            api_key: quarkConfig.api_key || ''
          });
          break;
        case 'shodan':
          const shodanConfig = currentConfig?.shodan || {};
          console.log('🔍 Shodan配置:', shodanConfig);
          console.log('🔍 Shodan查询:', values.query);
          
          response = await apiService.searchEngines.shodan({
            query: values.query,
            limit: values.size || 50,
            api_key: shodanConfig.api_key || ''
          });
          break;
        default:
          message.error('不支持的搜索引擎');
          return;
      }

      console.log(`🎯 ${engine}响应数据:`, response?.data);
        console.log(`🎯 ${engine}完整响应:`, response);

      if (response && response.data) {
        const data = response.data;
        console.log(`🔍 ${engine.toUpperCase()}响应详情:`, { 
          success: data.success, 
          message: data.message, 
          error: data.error,
          resultsCount: data.results?.length || 0 
        });
        
        // 🔥 检查是否返回错误（积分不足、配额不足等）
        if (data.success === false || data.error) {
          const errorMsg = data.message || data.error || '未知错误';
          console.error(`❌ ${engine.toUpperCase()}搜索失败:`, errorMsg);
          
          // 🔥 检查是否是积分/配额相关错误
          const isQuotaError = /积分|配额|余额|不足|insufficient|quota|balance|credit/i.test(errorMsg);
          if (isQuotaError) {
            message.error(`❌ ${engine.toUpperCase()}搜索失败：${errorMsg} 💡 账户积分/配额不足，请检查账户余额。`, 8);
          } else {
            message.error(`❌ ${engine.toUpperCase()}搜索失败：${errorMsg}`, 5);
          }
          setLocalLoading(false);
          return;
        }
        
        let searchResultsData: any[] = [];
        let success = false;

        // 检查后端返回的数据格式
        console.log('🔍 完整响应数据:', data);
        console.log('🔍 data.success:', data.success);
        console.log('🔍 data.results:', data.results);
        console.log('🔍 data.output:', data.output);
        console.log('🔍 data.results类型:', typeof data.results, Array.isArray(data.results));
        
        // 修复数据解析逻辑：工具执行API可能返回不同格式
        let resultsArray: any[] = [];
        
        // 方式1: 直接从顶层results字段获取（移除success检查）
        if (data.results && Array.isArray(data.results) && data.results.length > 0) {
          resultsArray = data.results;
          console.log('🔍 使用data.results:', resultsArray.length, '条数据');
          console.log('🔍 第一条数据示例:', resultsArray[0]);
          console.log('🔍 前3条数据:', resultsArray.slice(0, 3));
        }
        // 方式2: 尝试从output字段解析JSON
        else if (data.success === true && data.output && typeof data.output === 'string') {
          console.log('📄 尝试从output解析JSON数据...');
          try {
            const outputData = JSON.parse(data.output);
            if (outputData.data && outputData.data.results && Array.isArray(outputData.data.results)) {
              resultsArray = outputData.data.results;
              console.log('🔍 从output.data.results解析:', resultsArray.length, '条数据');
            } else if (outputData.results && Array.isArray(outputData.results)) {
              resultsArray = outputData.results;
              console.log('🔍 从output.results解析:', resultsArray.length, '条数据');
            }
          } catch (e) {
            console.log('⚠️ output不是JSON格式，尝试文本解析');
          }
        }
        
        if (resultsArray.length === 0) {
          console.log('❌ 未找到有效的results数组');
          console.log('🔍 data结构:', Object.keys(data));
        }
        
        if (resultsArray.length > 0) {
          // 过滤空对象
          const validItems = resultsArray.filter((item: any, index: number) => {
            const isValid = item && typeof item === 'object' && Object.keys(item).length > 0;
            if (!isValid) {
              console.log(`⚠️ 跳过空对象项 ${index + 1}:`, item);
            }
            return isValid;
          });
          
          console.log(`📊 过滤结果: 原始 ${resultsArray.length} 条，有效 ${validItems.length} 条`);
          
          if (validItems.length > 0) {
            searchResultsData = validItems.map((item: any, index: number) => {
            console.log(`🔍 原始数据项 ${index + 1}:`, item);
            
            const result = {
              id: item.id || `${engine}-${index}`,
              url: item.url || '',
              host: item.host || '',
              title: item.title || '',
              ip: item.ip || '',
              port: item.port || 80,
              domain: item.domain || '',
              protocol: item.protocol || 'http',
              server: item.server || '',
              country: item.country || '',
              region: item.region || '',
              city: item.city || '',
              as_organization: item.as_organization || '',
              as_number: item.as_number || '',
              banner: item.banner || '',
              cert: item.cert || '',
              fid: item.fid || '',
              structinfo: item.structinfo || '',
              os: item.os || '',
              product: item.product || '',
              lastupdatetime: item.lastupdatetime || '',
              engine: engine
            };
            
            console.log(`🔍 格式化结果 ${index + 1}:`, { url: result.url, host: result.host, title: result.title });
            return result;
          });
          success = true;
          console.log('✅ 数据解析成功，数量:', searchResultsData.length);
                  } else {
          console.log('❌ 所有数据项都是空对象，启动数据修复工具');
          
          // 直接使用全局数据修复工具处理空对象数组
          if (resultsArray.length > 0) {
            console.log('🔄 使用全局修复工具处理空对象数组...');
            searchResultsData = repairSearchResults(resultsArray, engine);
            if (searchResultsData.length > 0) {
              success = true;
              console.log('🔄 修复工具处理成功:', searchResultsData.length, '条');
            } else {
              // 如果修复工具也失败，创建基础展示数据
              console.log('🔄 修复工具失败，创建基础展示数据...');
              const displayCount = Math.min(resultsArray.length, 50); // 限制显示数量
              searchResultsData = Array.from({ length: displayCount }, (_, index) => ({
                id: `${engine}-display-${index}`,
                url: '',
                host: `result-${index + 1}`,
                title: `${engine.toUpperCase()} 搜索结果 ${index + 1}`,
                ip: '',
                port: 80,
                domain: '',
                protocol: 'http',
                server: '',
                country: '',
                region: '',
                city: '',
                as_organization: '',
                as_number: '',
                banner: `来自 ${engine.toUpperCase()} 的第 ${index + 1} 条搜索结果`,
                cert: '',
                fid: '',
                structinfo: '',
                os: '',
                product: '',
                lastupdatetime: '',
                engine: engine
              }));
              success = true;
              console.log('🔄 创建基础展示数据成功:', searchResultsData.length, '条');
            }
          }
        }
        }
        // 如果results数组为空或全是空对象，尝试其他数据源
        if (searchResultsData.length === 0) {
          console.log('🔄 尝试其他数据解析方式...');
          
          // 尝试从data.data字段获取
          if (data.data && Array.isArray(data.data)) {
            console.log('🔍 尝试从data.data解析:', data.data.length, '条');
            const validDataItems = data.data.filter((item: any) => 
              item && typeof item === 'object' && Object.keys(item).length > 0
            );
            if (validDataItems.length > 0) {
              searchResultsData = validDataItems.map((item: any, index: number) => ({
                id: item.id || `${engine}-data-${index}`,
                url: item.url || item.link || '',
                host: item.host || item.hostname || '',
                title: item.title || item.name || '',
                ip: item.ip || item.address || '',
                port: item.port || 80,
                domain: item.domain || item.host || '',
                protocol: item.protocol || item.scheme || 'http',
                server: item.server || item.service || '',
                country: item.country || item.location?.country || '',
                region: item.region || item.location?.region || '',
                city: item.city || item.location?.city || '',
                as_organization: item.as_organization || item.org || '',
                as_number: item.as_number || '',
                banner: item.banner || item.service_banner || '',
                cert: item.cert || item.certificate || '',
                fid: item.fid || '',
                structinfo: item.structinfo || '',
                os: item.os || item.operating_system || '',
                product: item.product || item.service_name || '',
                lastupdatetime: item.lastupdatetime || item.last_update_time || item.updated_at || '',
                engine: engine
              }));
              success = true;
              console.log('✅ 从data.data解析成功，数量:', searchResultsData.length);
            }
          }
        }
        
        // 情况2: 有output字段，从文本中解析数据
        if (searchResultsData.length === 0 && data.success === true && data.output && typeof data.output === 'string') {
          console.log('📄 开始从output解析数据...');
          const lines = data.output.split('\n');
          const resultLines: any[] = [];
          
          for (let i = 0; i < lines.length; i++) {
            const line = lines[i];
            
            // 匹配包含 | 和域名/IP 的数据行
            if (line.includes('|') && line.includes('.') && !line.includes('nginx/') && !line.includes('duration:')) {
              const parts = line.split('|').map((p: string) => p.trim());
              
              if (parts.length >= 4) {
                const host = parts[0] || '';
                const title = parts[1] || '';
                const ip = parts[2] || '';
                const portStr = parts[3] || '80';
                
                // 智能检测协议
                let protocol = 'http';
                if (host.startsWith('https://') || portStr === '443') {
                  protocol = 'https';
                } else if (parts.length > 4 && parts[4]) {
                  protocol = parts[4]; // 使用第5个字段作为协议
                }
                
                const server = parts.length > 5 ? parts[5] || '' : '';
                
                // 解析端口
                let port = 80;
                if (portStr && !isNaN(parseInt(portStr))) {
                  port = parseInt(portStr);
                }
                
                // 提取域名
                let domain = '';
                if (host.includes('.')) {
                  domain = host.replace(/^https?:\/\//, '').split('/')[0].split(':')[0];
                }
                
                // 构建完整URL
                const cleanHost = host.replace(/^https?:\/\//, '');
                const url = `${protocol}://${cleanHost}${(port !== 80 && port !== 443) ? ':' + port : ''}`;
                
                resultLines.push({
                  url: url,
                  host: cleanHost,
                  title: title,
                  ip: ip,
                  port: port,
                  domain: domain,
                  protocol: protocol,
                  server: server,
                  country: '',
                  region: '',
                  city: '',
                  as_organization: '',
                  as_number: '',
                  banner: '',
                  cert: '',
                  fid: '',
                  structinfo: '',
                  os: '',
                  product: '',
                  lastupdatetime: '',
                  engine: engine
                });
              }
            }
          }
          
          if (resultLines.length > 0) {
            searchResultsData = resultLines;
            success = true;
            console.log('✅ 从output解析成功，数量:', resultLines.length);
          }
        }

        if (success) {
          // 添加ID并更新当前引擎的结果
          const formattedResults: SearchResult[] = searchResultsData.map((result, index) => ({
            ...result,
            id: `${engine}-${index}`
          }));

          // 更新当前引擎的搜索结果
          updateEngineResults(engine, formattedResults);
          
          // 保存总数（从响应中获取）
          const totalCount = data.total || formattedResults.length;
          setTotalCounts(prev => ({
            ...prev,
            [engine]: totalCount
          }));
          
          message.success(`🎉 ${engine.toUpperCase()}搜索完成！当前页 ${formattedResults.length} 条，总计 ${totalCount.toLocaleString()} 条`);
          return {
            kind: 'search',
            engine,
            query: values.query,
            page: 1,
            results: formattedResults,
            totalCount,
          };
        } else {
          // 🔥 检查响应中是否有错误信息
          const errorMsg = response?.data?.message || response?.data?.error || '未知错误';
          const isQuotaError = /积分|配额|余额|不足|insufficient|quota|balance|credit/i.test(errorMsg);
          
          if (isQuotaError) {
            message.error(`❌ ${engine.toUpperCase()}搜索失败：${errorMsg} 💡 账户积分/配额不足，请检查账户余额。`, 8);
          } else {
            message.error(`❌ ${engine.toUpperCase()}搜索失败：${errorMsg}`, 5);
          }
        }
      }
    } catch (error: any) {
      console.error(`${engine}搜索失败:`, error);
      const errorMsg = error.response?.data?.message || error.response?.data?.error || error.message || '未知错误';
      const isQuotaError = /积分|配额|余额|不足|insufficient|quota|balance|credit/i.test(errorMsg);
      
      if (isQuotaError) {
        message.error(`❌ ${engine.toUpperCase()}搜索失败：${errorMsg} 💡 账户积分/配额不足，请检查账户余额。`, 8);
      } else {
        message.error(`搜索失败：${errorMsg}`, 5);
      }
    } finally {
      setLocalLoading(false);
    }
  };

  // 打开导出对话框
  const handleOpenExportModal = () => {
    const total = totalCounts[activeKey as keyof typeof totalCounts] || 0;
    if (total === 0) {
      message.warning('请先执行搜索');
      return;
    }
    setExportCount(Math.min(10000, total)); // 默认导出10000条或总数
    setExportModalVisible(true);
  };

  // 跳转到指定页
  const handleJumpToPage = async (engine: string, targetPage: number) => {
    const currentQuery = currentQueries[engine as keyof typeof currentQueries];
    if (!currentQuery) {
      message.warning('请先执行搜索');
      return;
    }
    
    const total = totalCounts[engine as keyof typeof totalCounts] || 0;
    const maxPage = Math.ceil(total / 100); // 每页100条
    
    if (targetPage < 1 || targetPage > maxPage) {
      message.warning(`页码范围: 1 - ${maxPage}`);
      return;
    }

    setLocalLoading(true);
    
    try {
      const currentConfig = await loadGlobalConfig();
      let response;

      switch (engine) {
        case 'fofa':
          const fofaConfig = currentConfig?.fofa || {};
          const fieldsStr = getSafeFofaFields(selectedFields.fofa);

          response = await apiService.searchEngines.fofa({
            query: currentQuery,
            size: 100,
            page: targetPage,
            full: false,
            full_search: fofaFullSearch,
            fields: fieldsStr,
            api_key: fofaConfig.api_key || '',
            api_email: fofaConfig.email || fofaConfig.api_email || ''
          });
          break;
        case 'hunter':
          const hunterConfig = currentConfig?.hunter || {};
          response = await apiService.searchEngines.hunter({
            query: currentQuery,
            page: targetPage,
            page_size: 100,
            api_key: hunterConfig.api_key || ''
          });
          break;
        case 'quark':
          const quarkConfig = currentConfig?.quark || {};
          response = await apiService.searchEngines.quark({
            query: currentQuery,
            page: targetPage,
            size: 100,
            api_key: quarkConfig.api_key || ''
          });
          break;
        default:
          message.error('不支持的搜索引擎');
          return;
      }

      if (response?.data?.results) {
        const formattedResults: SearchResult[] = response.data.results.map((item: any, index: number) => ({
          id: `${engine}-${(targetPage - 1) * 100 + index}`,
          url: item.url || '',
          host: item.host || '',
          title: item.title || '',
          ip: item.ip || '',
          port: item.port || 80,
          domain: item.domain || '',
          protocol: item.protocol || 'http',
          server: item.server || '',
          country: item.country || '',
          region: item.region || '',
          city: item.city || '',
          as_organization: item.as_organization || '',
          as_number: item.as_number || '',
          banner: item.banner || '',
          cert: item.cert || '',
          fid: item.fid || '',
          structinfo: item.structinfo || '',
          os: item.os || '',
          product: item.product || '',
          lastupdatetime: item.lastupdatetime || '',
          engine: engine
        }));

        updateEngineResults(engine, formattedResults);
        setCurrentPages(prev => ({ ...prev, [engine]: targetPage }));
        setPagination({ current: 1, pageSize: 100 }); // 重置本地分页
        setJumpPage(targetPage);
        message.success(`已跳转到第 ${targetPage} 页`);
        return {
          kind: 'page',
          engine,
          page: targetPage,
          results: formattedResults,
        };
      }
    } catch (error: any) {
      console.error('跳转页面失败:', error);
      message.error(`跳转失败: ${error.message}`);
    } finally {
      setLocalLoading(false);
    }
  };

  const applySearchRequestResult = useCallback((payload: any) => {
    if (!payload?.engine || !Array.isArray(payload.results)) return;

    updateEngineResults(payload.engine, payload.results);
    setPagination({ current: 1, pageSize: 100 });

    if (payload.kind === 'search') {
      if (payload.query) {
        setCurrentQueries(prev => ({ ...prev, [payload.engine]: payload.query }));
      }
      setCurrentPages(prev => ({ ...prev, [payload.engine]: payload.page || 1 }));
      if (typeof payload.totalCount === 'number') {
        setTotalCounts(prev => ({ ...prev, [payload.engine]: payload.totalCount }));
      }
      message.success(`已恢复 ${payload.engine.toUpperCase()} 搜索结果：${payload.results.length} 条`);
      return;
    }

    if (payload.kind === 'page') {
      setCurrentPages(prev => ({ ...prev, [payload.engine]: payload.page || 1 }));
      setJumpPage(payload.page || 1);
      message.success(`已恢复 ${payload.engine.toUpperCase()} 第 ${payload.page || 1} 页结果`);
    }
  }, [message, setCurrentPages, setCurrentQueries, setTotalCounts]);

  const applySearchRequestError = useCallback((error: any) => {
    const errorMsg = error?.response?.data?.message || error?.response?.data?.error || error?.message || '搜索请求失败';
    message.error(errorMsg);
  }, [message]);

  useEffect(() => {
    setSearchCallbacks(applySearchRequestResult, applySearchRequestError);
  }, [applySearchRequestError, applySearchRequestResult, setSearchCallbacks]);

  useEffect(() => {
    setPageCallbacks(applySearchRequestResult, applySearchRequestError);
  }, [applySearchRequestError, applySearchRequestResult, setPageCallbacks]);

  const startSearchRequest = (engine: string, values: any) => {
    fireSearchRequest(
      () => handleSearch(engine, values),
      () => undefined,
      applySearchRequestError,
    );
  };

  const startPageRequest = (engine: string, targetPage: number) => {
    firePageRequest(
      () => handleJumpToPage(engine, targetPage),
      () => undefined,
      applySearchRequestError,
    );
  };

  // 执行导出
  const handleExportResults = async () => {
    const engine = activeKey;
    const currentQuery = currentQueries[engine as keyof typeof currentQueries];
    const total = totalCounts[engine as keyof typeof totalCounts] || 0;
    
    if (total === 0 || !currentQuery) {
      message.warning('请先执行搜索');
      return;
    }

    // 限制导出数量不超过总数
    const actualExportCount = Math.min(exportCount, total);
    
    setExporting(true);
    setExportModalVisible(false);
    message.loading({ content: `正在导出 ${actualExportCount.toLocaleString()} 条数据...`, key: 'export', duration: 0 });

    try {
      const currentConfig = await loadGlobalConfig();
      let exportData: any[] = [];

      // 根据不同搜索引擎执行导出
      switch (engine) {
        case 'fofa':
          const fofaConfig = currentConfig?.fofa || {};
          const fieldsStr = getSafeFofaFields(selectedFields.fofa);

          const fofaResponse = await apiService.searchEngines.fofa({
            query: currentQuery,
            size: actualExportCount,
            page: 1,
            full: true,
            full_search: fofaFullSearch,
            fields: fieldsStr,
            api_key: fofaConfig.api_key || '',
            api_email: fofaConfig.email || fofaConfig.api_email || ''
          });
          exportData = fofaResponse?.data?.results || [];
          break;

        case 'hunter':
          const hunterConfig = currentConfig?.hunter || {};
          // Hunter 分页导出
          const hunterPageSize = 100;
          const hunterPages = Math.ceil(actualExportCount / hunterPageSize);
          for (let page = 1; page <= hunterPages; page++) {
            const hunterResponse = await apiService.searchEngines.hunter({
              query: currentQuery,
              page: page,
              page_size: hunterPageSize,
              api_key: hunterConfig.api_key || ''
            });
            if (hunterResponse?.data?.results) {
              exportData = exportData.concat(hunterResponse.data.results);
            }
            if (exportData.length >= actualExportCount) break;
          }
          exportData = exportData.slice(0, actualExportCount);
          break;

        case 'quark':
          const quarkConfig = currentConfig?.quark || {};
          // Quark 分页导出
          const quarkPageSize = 100;
          const quarkPages = Math.ceil(actualExportCount / quarkPageSize);
          for (let page = 1; page <= quarkPages; page++) {
            const quarkResponse = await apiService.searchEngines.quark({
              query: currentQuery,
              page: page,
              size: quarkPageSize,
              api_key: quarkConfig.api_key || ''
            });
            if (quarkResponse?.data?.results) {
              exportData = exportData.concat(quarkResponse.data.results);
            }
            if (exportData.length >= actualExportCount) break;
          }
          exportData = exportData.slice(0, actualExportCount);
          break;

        default:
          message.error({ content: '不支持的搜索引擎导出', key: 'export' });
          setExporting(false);
          return;
      }

      if (exportData.length > 0) {
        // 生成CSV
        const csvContent = [
          ['序号', '引擎', 'URL', '标题', 'IP地址', '端口', '协议', '域名', '更新时间'].join(','),
          ...exportData.map((result: any, index: number) => {
            const url = result.url || (result.protocol && result.host ? 
              `${result.protocol}://${result.host}${result.port && result.port !== 80 && result.port !== 443 ? `:${result.port}` : ''}` : '');
            return [
              index + 1,
              engine,
              `"${url}"`,
              `"${(result.title || '').replace(/"/g, '""')}"`,
              result.ip || '',
              result.port || '',
              result.protocol || '',
              result.domain || '',
              result.lastupdatetime || result.updated_at || ''
            ].join(',');
          })
        ].join('\n');

        const blob = new Blob(['\ufeff' + csvContent], { type: 'text/csv;charset=utf-8;' });
        const link = document.createElement('a');
        const url = URL.createObjectURL(blob);
        link.setAttribute('href', url);
        link.setAttribute('download', `${engine}-export-${exportData.length}-${Date.now()}.csv`);
        link.style.visibility = 'hidden';
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
        
        message.success({ content: `导出成功！共 ${exportData.length.toLocaleString()} 条`, key: 'export' });
      } else {
        message.error({ content: '导出失败：无数据', key: 'export' });
      }
    } catch (error: any) {
      console.error('导出失败:', error);
      const errorMsg = error.response?.data?.message || error.response?.data?.error || error.message || '未知错误';
      const isQuotaError = /积分|配额|余额|不足|insufficient|quota|balance|credit/i.test(errorMsg);
      
      if (isQuotaError) {
        message.error({ 
          content: `❌ 导出失败：${errorMsg}\n\n💡 提示：您的账户积分/配额不足，无法导出数据。请检查账户余额或联系管理员。\n\n💡 建议：可以尝试减少导出数量或使用分页导出。`, 
          key: 'export',
          duration: 10,
        });
      } else {
        message.error({ 
          content: `导出失败：${errorMsg}`, 
          key: 'export',
          duration: 5,
        });
      }
    } finally {
      setExporting(false);
    }
  };

  // 字段配置映射
  const fieldConfig: Record<string, any> = {
    index: {
      title: '序号',
      key: 'index',
      width: 45,
      render: (_: any, __: any, index: number) => (
        <span className="search-table-index">{index + 1}</span>
      ),
    },
    productIcon: {
      title: '产品',
      key: 'productIcon',
      width: 50,
      render: (_: any, record: SearchResult) => {
        const iconInfo = getProductIcon(record.product || '', record.title || '', record.server || '');
        return (
          <Tooltip title={record.product || record.server || '未知'}>
            <Avatar 
              size={24} 
              style={{ 
                backgroundColor: iconInfo.color,
                fontSize: '14px',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center'
              }}
            >
              {iconInfo.icon}
            </Avatar>
          </Tooltip>
        );
      },
    },
    url: {
      title: 'URL',
      dataIndex: 'url',
      key: 'url',
      width: 130,
      ellipsis: true,
      render: (url: string, record: SearchResult) => {
        // 如果没有URL，尝试构造一个
        const displayUrl = url || (record.protocol && record.host ? 
          `${record.protocol}://${record.host}${record.port && record.port !== 80 && record.port !== 443 ? `:${record.port}` : ''}` : 
          '');
        
        return displayUrl ? (
          <a href={displayUrl} target="_blank" rel="noopener noreferrer" className="search-table-link">
            {displayUrl}
        </a>
        ) : (
          <span className="search-table-muted">{record.ip || record.host || '-'}</span>
        );
      },
    },
    host: {
      title: '主机',
      dataIndex: 'host',
      key: 'host',
      width: 130,
      ellipsis: true,
      render: (host: string) => (
        <Text className="search-table-mono">{host}</Text>
      ),
    },
    title: {
      title: '标题',
      dataIndex: 'title',
      key: 'title',
      width: 150,
      ellipsis: true,
      render: (title: string, record: SearchResult) => {
        // 如果没有标题，尝试使用其他字段
        const displayTitle = title || record.banner || record.server || record.product || record.host || '未知服务';
        return (
          <span className="search-table-text">
            {displayTitle}
          </span>
        );
      },
    },
    ip: {
      title: 'IP地址',
      dataIndex: 'ip',
      key: 'ip',
      width: 100,
      render: (ip: string) => (
        <Text className="search-table-mono">{ip}</Text>
      ),
    },
    port: {
      title: '端口',
      dataIndex: 'port',
      key: 'port',
      width: 60,
      render: (port: number) => (
        <Tag color="orange" style={{ fontSize: '11px', padding: '1px 6px' }}>{port}</Tag>
      ),
    },
    domain: {
      title: '域名',
      dataIndex: 'domain',
      key: 'domain',
      width: 130,
      ellipsis: true,
      render: (domain: string) => (
        <Text className="search-table-mono">{domain}</Text>
      ),
    },
    protocol: {
      title: '协议',
      dataIndex: 'protocol',
      key: 'protocol',
      width: 60,
      render: (protocol: string) => (
        <Tag color={protocol === 'https' ? 'green' : 'blue'} style={{ fontSize: '11px', padding: '1px 6px' }}>{protocol}</Tag>
      ),
    },
    server: {
      title: '服务器',
      dataIndex: 'server',
      key: 'server',
      width: 130,
      ellipsis: true,
      render: (server: string) => (
        <Text className="search-table-mono">{server}</Text>
      ),
    },
    country: {
      title: '国家',
      dataIndex: 'country',
      key: 'country',
      width: 80,
      render: (country: string) => (
        <Text className="search-table-text">{country}</Text>
      ),
    },
    region: {
      title: '地区',
      dataIndex: 'region',
      key: 'region',
      width: 100,
      render: (region: string) => (
        <Text className="search-table-text">{region}</Text>
      ),
    },
    city: {
      title: '城市',
      dataIndex: 'city',
      key: 'city',
      width: 100,
      render: (city: string) => (
        <Text className="search-table-text">{city}</Text>
      ),
    },
    as_organization: {
      title: 'AS组织',
      dataIndex: 'as_organization',
      key: 'as_organization',
      width: 150,
      ellipsis: true,
      render: (org: string) => (
        <Text className="search-table-text">{org}</Text>
      ),
    },
    as_number: {
      title: 'AS编号',
      dataIndex: 'as_number',
      key: 'as_number',
      width: 100,
      render: (num: string) => (
        <Text className="search-table-text">{num}</Text>
      ),
    },
    banner: {
      title: 'Banner',
      dataIndex: 'banner',
      key: 'banner',
      width: 200,
      ellipsis: true,
      render: (banner: string) => (
        <Text className="search-table-mono-text">{banner}</Text>
      ),
    },
    cert: {
      title: '证书',
      dataIndex: 'cert',
      key: 'cert',
      width: 200,
      ellipsis: true,
      render: (cert: string) => (
        <Text className="search-table-mono-text">{cert}</Text>
      ),
    },
    fid: {
      title: 'FOFA ID',
      dataIndex: 'fid',
      key: 'fid',
      width: 100,
      render: (fid: string) => (
        <Text className="search-table-text">{fid}</Text>
      ),
    },
    structinfo: {
      title: '结构化信息',
      dataIndex: 'structinfo',
      key: 'structinfo',
      width: 200,
      ellipsis: true,
      render: (info: string) => (
        <Text className="search-table-text">{info}</Text>
      ),
    },
    os: {
      title: '操作系统',
      dataIndex: 'os',
      key: 'os',
      width: 120,
      ellipsis: true,
      render: (os: string) => (
        <Text className="search-table-text">{os}</Text>
      ),
    },
    product: {
      title: '产品',
      dataIndex: 'product',
      key: 'product',
      width: 120,
      ellipsis: true,
      render: (product: string) => (
        <Text className="search-table-text">{product}</Text>
      ),
    },
    lastupdatetime: {
      title: '更新时间',
      dataIndex: 'lastupdatetime',
      key: 'lastupdatetime',
      width: 150,
      render: (time: string) => (
        <Text className="search-table-text">{time || '-'}</Text>
      ),
    }
  };

    // 根据搜索引擎获取可用字段选项
  const getFieldOptions = (engine: string) => {
    const commonFields = [
      { label: <span className="search-field-option">URL</span>, value: 'url' },
      { label: <span className="search-field-option">主机</span>, value: 'host' },
      { label: <span className="search-field-option">标题</span>, value: 'title' },
      { label: <span className="search-field-option">IP地址</span>, value: 'ip' },
      { label: <span className="search-field-option">端口</span>, value: 'port' },
      { label: <span className="search-field-option">域名</span>, value: 'domain' },
      { label: <span className="search-field-option">协议</span>, value: 'protocol' },
      { label: <span className="search-field-option">服务器</span>, value: 'server' },
      { label: <span className="search-field-option">国家</span>, value: 'country' },
      { label: <span className="search-field-option">地区</span>, value: 'region' },
      { label: <span className="search-field-option">城市</span>, value: 'city' },
    ];

    switch (engine) {
      case 'fofa':
        return [
          ...commonFields,
          { label: <span className="search-field-option">AS组织</span>, value: 'as_organization' },
          { label: <span className="search-field-option">AS编号</span>, value: 'as_number' },
          { label: <span className="search-field-option">Banner</span>, value: 'banner' },
          { label: <span className="search-field-option">证书</span>, value: 'cert' },
          { label: <span className="search-field-option">FOFA ID</span>, value: 'fid' },
          { label: <span className="search-field-option">结构化信息</span>, value: 'structinfo' },
          { label: <span className="search-field-option">更新时间</span>, value: 'lastupdatetime' }
        ];
      case 'hunter':
        return [
          ...commonFields,
          { label: <span className="search-field-option">AS组织</span>, value: 'as_organization' },
          { label: <span className="search-field-option">Banner</span>, value: 'banner' }
        ];
      case 'quark':
        return [
          ...commonFields,
          { label: <span className="search-field-option">AS组织</span>, value: 'as_organization' },
          { label: <span className="search-field-option">Banner</span>, value: 'banner' }
        ];
      case 'shodan':
        return [
          ...commonFields,
          { label: <span className="search-field-option">AS组织</span>, value: 'as_organization' },
          { label: <span className="search-field-option">Banner</span>, value: 'banner' },
          { label: <span className="search-field-option">操作系统</span>, value: 'os' },
          { label: <span className="search-field-option">产品</span>, value: 'product' }
        ];
      default:
        return commonFields;
    }
  };

  // 根据当前引擎和选中字段动态生成表格列
  const getTableColumns = (engine: string) => {
    const engineFields = selectedFields[engine as keyof typeof selectedFields] || [];
    const columns = [fieldConfig.index]; // 序号列始终显示
    
    console.log(`🔍 ${engine}当前选中字段:`, engineFields);
    
    // 根据选中的字段添加对应的列
    engineFields.forEach(field => {
      if (fieldConfig[field]) {
        columns.push(fieldConfig[field]);
        console.log(`✅ 添加${field}列`);
      } else {
        console.log(`❌ 字段${field}没有对应的列配置`);
      }
    });
    
    // 如果没有选中任何字段，显示默认列
    if (engineFields.length === 0) {
      console.log('⚠️ 没有选中字段，使用默认列');
      columns.push(
        fieldConfig.url,
        fieldConfig.title,
        fieldConfig.ip,
        fieldConfig.port,
        fieldConfig.protocol,
        fieldConfig.domain
      );
    }
    
    console.log(`🔍 ${engine}最终表格列数:`, columns.length);
    return columns;
  };

  // 渲染搜索表单
  const renderSearchForm = (engine: string) => {
    const currentResults = searchResults[engine as keyof typeof searchResults] || [];
    const engineTotal = totalCounts[engine as keyof typeof totalCounts] || 0;
    const tableColumns = getTableColumns(engine);

    return (
      <Card
        className="search-engine-card search-engine-workbench"
        styles={{ body: { flex: 1, display: 'flex', flexDirection: 'column', overflow: 'hidden' } }}
      >
        {/* 搜索表单 */}
        <Form
          className="search-engine-toolbar"
          onFinish={(values) => startSearchRequest(engine, values)}
          initialValues={{
            ...(engine === 'fofa' ? { 
              fields: selectedFields[engine as keyof typeof selectedFields],
              size: 10000000  // FOFA默认查询1000万条
            } : {}),
            page: 1,
            size: engine === 'fofa' ? 10000000 : 50,  // FOFA用1000万，其他用50
            page_size: 50  // Hunter使用page_size字段
          }}
        >
          <Row gutter={12} align="middle" className="search-engine-toolbar-grid">
            <Col span={8}>
              <Form.Item
                label={<span className="search-form-label">搜索查询</span>}
                name="query"
                rules={[{ required: true, message: '请输入搜索查询' }]}
                style={{ marginBottom: 0 }}
              >
                <Input 
                  placeholder={getPlaceholder(engine)}
                  className="search-form-input"
                />
              </Form.Item>
            </Col>
            
            {/* 字段选择按钮 - 向左移动，不显示标签 */}
            <Col span={4}>
              <Form.Item 
                {...(engine === 'fofa' ? { name: 'fields' } : {})}
                style={{ marginBottom: 0 }}
              >
                <div className="search-engine-field-anchor">
                  <div 
                    className="search-field-btn"
                    onClick={() => {
                      const element = document.getElementById(`field-collapse-${engine}`);
                      if (element) {
                        const isHidden = element.style.display === 'none';
                        element.style.display = isHidden ? 'block' : 'none';
                      }
                    }}
                  >
                    <span>查询字段({selectedFields[engine as keyof typeof selectedFields]?.length || 0})</span>
                  </div>
                  
                  {/* 浮动的字段选择面板 */}
                  <div 
                    id={`field-collapse-${engine}`}
                    className="search-field-panel"
                    style={{ display: 'none' }}
                  >
                    <Checkbox.Group
                      value={selectedFields[engine as keyof typeof selectedFields]}
                      onChange={(checkedValues) => {
                        setSelectedFields(prev => ({
                          ...prev,
                          [engine]: checkedValues as string[]
                        }));
                      }}
                      style={{ 
                        width: '100%',
                        display: 'grid', 
                        gridTemplateColumns: '1fr 1fr', 
                        gap: '6px 12px'
                      }}
                      options={getFieldOptions(engine)}
                    />
                  </div>
                </div>
              </Form.Item>
            </Col>
            
            
            {/* 页码和数量控制 - 只对Hunter、Quark和Shodan显示 */}
            {/* FOFA 全量搜索开关 */}
            {engine === 'fofa' && (
              <Col span={3}>
                <Form.Item style={{ marginBottom: 0 }}>
                  <Tooltip title="默认只搜索1年内数据，开启后搜索全部历史数据">
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                      <Switch
                        checked={fofaFullSearch}
                        onChange={setFofaFullSearch}
                        size="small"
                      />
                      <span className="search-form-label" style={{ cursor: 'pointer' }}>
                        <HistoryOutlined style={{ marginRight: 4 }} />
                        全量
                      </span>
                    </div>
                  </Tooltip>
                </Form.Item>
              </Col>
            )}
            {/* Shodan 仍使用旧的页码和数量控制 */}
            {engine === 'shodan' && (
              <Col span={3}>
                <Form.Item 
                  label={<span className="search-form-label">数量</span>} 
                  name="size"
                  style={{ marginBottom: 0 }}
                >
                  <Input 
                    defaultValue="50"
                    className="search-form-input"
                    style={{ width: '100%' }} 
                  />
                </Form.Item>
              </Col>
            )}
            <Col span={engine === 'shodan' ? 3 : 6}>
              <Form.Item style={{ marginBottom: 0 }}>
                <Button
                  type="primary"
                  htmlType="submit"
                  icon={<SearchOutlined />}
                  loading={loading}
                  className="search-primary-btn"
                >
                  搜索
                </Button>
              </Form.Item>
            </Col>
            <Col span={3}>
              <Form.Item style={{ marginBottom: 0 }}>
                <Button
                  size="small"
                  icon={<ExportOutlined />}
                  onClick={handleOpenExportModal}
                  disabled={totalCounts[engine as keyof typeof totalCounts] === 0}
                  loading={exporting}
                  className={totalCounts[engine as keyof typeof totalCounts] > 0 ? 'search-primary-btn' : 'search-outline-btn'}
                >
                  导出
                </Button>
              </Form.Item>
            </Col>
          </Row>
        </Form>

        {/* 搜索结果表格 */}
        <div className="search-engine-results-shell">
          <Table
            columns={tableColumns}
            dataSource={currentResults}
            rowKey="id"
            size="small"
            tableLayout="fixed"
          pagination={{
            current: pagination.current,
            pageSize: pagination.pageSize,
            total: currentResults.length,
            pageSizeOptions: ['10', '20', '50', '100', '200', '500', '1000'],
            showSizeChanger: true,
            showQuickJumper: true,
            showTotal: (total, range) => {
              const totalRows = engineTotal || total;
              const maxPage = Math.ceil(engineTotal / 100);
              return (
                <span className="search-engine-pagination-summary">
                  <span className="search-engine-pagination-main">
                    第 {range[0]}-{range[1]} 条/共 <strong>{totalRows.toLocaleString()}</strong> 条
                    {totalRows > total && <span className="search-engine-pagination-note">(当前页显示 {total} 条)</span>}
                  </span>
                  {(engine === 'fofa' || engine === 'hunter' || engine === 'quark') && engineTotal > 100 && (
                    <span className="search-engine-pagination-jump">
                      <span>跳转到第</span>
                      <Input
                        value={jumpPage}
                        onChange={(e) => {
                          const val = e.target.value;
                          if (val === '') { setJumpPage('' as any); return; }
                          const num = parseInt(val);
                          if (!isNaN(num)) setJumpPage(num);
                        }}
                        onBlur={(e) => {
                          const val = parseInt(e.target.value);
                          if (isNaN(val) || val <= 0) setJumpPage(1);
                          else setJumpPage(Math.min(maxPage, Math.max(1, val)));
                        }}
                        size="small"
                        className="search-engine-jump-input"
                      />
                      <span>页</span>
                      <Button
                        size="small"
                        type="primary"
                        onClick={() => startPageRequest(engine, jumpPage)}
                        loading={loading}
                        className="search-primary-btn"
                      >
                        跳转
                      </Button>
                      <span className="search-engine-pagination-note">
                        (共 {maxPage.toLocaleString()} 页，当前第 {currentPages[engine as keyof typeof currentPages]} 页)
                      </span>
                    </span>
                  )}
                </span>
              );
            },
            onChange: (page, pageSize) => {
              setPagination({ current: page, pageSize: pageSize || 100 });
            },
            style: { marginTop: '12px' }
          }}
          className="yokan-flex-table search-engine-table"
          style={{ background: 'transparent' }}
          components={{
            body: {
              row: (props: any) => (
                <tr 
                  {...props} 
                  style={{
                    ...props.style,
                    height: '32px'
                  }}
                />
              ),
              cell: (props: any) => (
                <td 
                  {...props} 
                  style={{
                    ...props.style,
                    padding: '4px 8px',
                    lineHeight: '1.2'
                  }}
                />
              )
            },
            header: {
              cell: (props: any) => (
                <th 
                  {...props} 
                  className="search-table-header"
                  style={{
                    ...props.style,
                    padding: '6px 8px',
                    fontSize: '12px',
                    fontWeight: 'bold'
                  }}
                />
              )
            }
          }}
        />
        </div>

        {currentResults.length === 0 && (
          <div className="tool-empty-state search-engine-empty">
            <DatabaseOutlined className="search-engine-empty-icon" />
            <div>暂无搜索结果</div>
            <div className="search-engine-empty-hint">
              请在上方输入查询条件并点击搜索
            </div>
          </div>
        )}
      </Card>
    );
  };

  // 获取占位符文本
  const getPlaceholder = (engine: string) => {
    switch (engine) {
      case 'fofa':
        return '例如: title="管理后台"';
      case 'hunter':
        return '例如: web.title="管理后台"';
      case 'quark':
        return '例如: service:"http"';
      case 'shodan':
        return '例如: port:80';
      default:
        return '请输入搜索查询';
    }
  };

  // 搜索语法生成器状态
  const [syntaxInputs, setSyntaxInputs] = useState<string>('');
  const [syntaxType, setSyntaxType] = useState<'domain' | 'ip'>('domain');
  const [generatedSyntax, setGeneratedSyntax] = useState<{
    fofa: string;
    hunter: string;
    quark: string;
  }>({ fofa: '', hunter: '', quark: '' });

  // Nday指纹生成器状态
  const [ndayFingerprints, setNdayFingerprints] = useState<NdayFingerprintData | null>(null);
  const [selectedNdayList, setSelectedNdayList] = useState<string[]>([]); // 多选列表
  const [ndaySearchKeyword, setNdaySearchKeyword] = useState<string>('');
  
  // 自定义指纹状态
  const [customFingerprints, setCustomFingerprints] = useState<NdayFingerprint[]>([]);
  const [addFpModalVisible, setAddFpModalVisible] = useState(false);
  const [newFpForm, setNewFpForm] = useState({
    name: '',
    fofa: '',
    hunter: '',
    quake: ''
  });

  // 加载自定义指纹（从localStorage）
  useEffect(() => {
    const saved = localStorage.getItem('customNdayFingerprints');
    if (saved) {
      try {
        setCustomFingerprints(JSON.parse(saved));
      } catch (e) {
        console.error('加载自定义指纹失败:', e);
      }
    }
  }, []);

  // 保存自定义指纹
  const saveCustomFingerprints = (fps: NdayFingerprint[]) => {
    setCustomFingerprints(fps);
    localStorage.setItem('customNdayFingerprints', JSON.stringify(fps));
  };

  // 添加自定义指纹
  const handleAddCustomFp = () => {
    if (!newFpForm.name || !newFpForm.fofa) {
      message.warning('请填写指纹名称和FOFA语法');
      return;
    }
    const newFp: NdayFingerprint = {
      name: newFpForm.name,
      keywords: [newFpForm.name.toLowerCase()],
      fofa: newFpForm.fofa,
      hunter: newFpForm.hunter || newFpForm.fofa.replace(/body=/g, 'web.body=').replace(/title=/g, 'web.title='),
      quake: newFpForm.quake || newFpForm.fofa.replace(/="/g, ':"').replace(/body=/g, 'body:').replace(/title=/g, 'title:'),
      risk: 'medium',
      description: `自定义指纹: ${newFpForm.name}`
    };
    saveCustomFingerprints([...customFingerprints, newFp]);
    setNewFpForm({ name: '', fofa: '', hunter: '', quake: '' });
    setAddFpModalVisible(false);
    message.success('指纹添加成功');
  };

  // 删除自定义指纹
  const handleDeleteCustomFp = (name: string) => {
    saveCustomFingerprints(customFingerprints.filter(fp => fp.name !== name));
    setSelectedNdayList(prev => prev.filter(n => n !== name));
    message.success('指纹已删除');
  };

  // 加载Nday指纹库
  useEffect(() => {
    const loadNdayFingerprints = async () => {
      try {
        const response = await apiService.settings.getNdayFingerprints();
        if (response.data && response.data.categories) {
          setNdayFingerprints(response.data);
        } else if (response.categories) {
          setNdayFingerprints(response);
        }
      } catch (error) {
        console.log('从API加载Nday指纹库失败，使用内置数据');
        // 使用内置的基础指纹数据
        setNdayFingerprints(BUILTIN_NDAY_FINGERPRINTS);
      }
    };
    loadNdayFingerprints();
  }, []);

  // 内置Nday指纹数据（备用）
  const BUILTIN_NDAY_FINGERPRINTS: NdayFingerprintData = {
    categories: [
      {
        name: "API接口泄露",
        icon: "🔌",
        color: "#1890ff",
        fingerprints: [
          { name: "Swagger UI", keywords: ["swagger", "openapi"], fofa: "body=\"swagger-ui\" || body=\"Swagger UI\"", hunter: "web.body=\"swagger-ui\"", quake: "body:\"swagger-ui\"", risk: "high", description: "Swagger API文档泄露" },
          { name: "GraphQL", keywords: ["graphql"], fofa: "body=\"graphiql\" || body=\"GraphQL Playground\"", hunter: "web.body=\"graphiql\"", quake: "body:\"graphiql\"", risk: "high", description: "GraphQL接口泄露" }
        ]
      },
      {
        name: "Spring生态",
        icon: "🍃",
        color: "#6db33f",
        fingerprints: [
          { name: "Spring Boot Actuator", keywords: ["actuator", "springboot"], fofa: "body=\"Whitelabel Error Page\" || body=\"actuator\"", hunter: "web.body=\"Whitelabel Error Page\"", quake: "body:\"Whitelabel Error Page\"", risk: "critical", description: "Spring Boot Actuator端点泄露" },
          { name: "Druid监控", keywords: ["druid"], fofa: "title=\"Druid Stat Index\"", hunter: "web.title=\"Druid Stat Index\"", quake: "title:\"Druid Stat Index\"", risk: "high", description: "Druid数据库连接池监控" },
          { name: "Nacos", keywords: ["nacos"], fofa: "title=\"Nacos\"", hunter: "web.title=\"Nacos\"", quake: "title:\"Nacos\"", risk: "critical", description: "Nacos配置中心" }
        ]
      },
      {
        name: "中间件",
        icon: "⚙️",
        color: "#fa8c16",
        fingerprints: [
          { name: "Apache Tomcat", keywords: ["tomcat"], fofa: "app=\"APACHE-Tomcat\"", hunter: "app.name=\"Tomcat\"", quake: "app:\"Tomcat\"", risk: "medium", description: "Apache Tomcat服务器" },
          { name: "Apache Solr", keywords: ["solr"], fofa: "app=\"APACHE-Solr\"", hunter: "app.name=\"Solr\"", quake: "app:\"Solr\"", risk: "critical", description: "Apache Solr搜索引擎" },
          { name: "Jenkins", keywords: ["jenkins"], fofa: "app=\"Jenkins\"", hunter: "app.name=\"Jenkins\"", quake: "app:\"Jenkins\"", risk: "critical", description: "Jenkins CI/CD服务器" },
          { name: "JBoss/WildFly", keywords: ["jboss", "wildfly"], fofa: "app=\"JBoss\"", hunter: "web.title=\"JBoss\"", quake: "title:\"JBoss\"", risk: "high", description: "JBoss应用服务器" },
          { name: "WebLogic", keywords: ["weblogic"], fofa: "app=\"Oracle-WebLogic\"", hunter: "app.name=\"WebLogic\"", quake: "app:\"WebLogic\"", risk: "critical", description: "Oracle WebLogic服务器" }
        ]
      },
      {
        name: "数据库",
        icon: "🗄️",
        color: "#722ed1",
        fingerprints: [
          { name: "Redis未授权", keywords: ["redis"], fofa: "protocol=\"redis\"", hunter: "protocol=\"redis\"", quake: "service:\"redis\"", risk: "critical", description: "Redis未授权访问" },
          { name: "Elasticsearch", keywords: ["elasticsearch", "elastic"], fofa: "app=\"Elasticsearch\"", hunter: "app.name=\"Elasticsearch\"", quake: "app:\"Elasticsearch\"", risk: "critical", description: "Elasticsearch未授权访问" },
          { name: "phpMyAdmin", keywords: ["phpmyadmin"], fofa: "app=\"phpMyAdmin\"", hunter: "web.title=\"phpMyAdmin\"", quake: "title:\"phpMyAdmin\"", risk: "high", description: "phpMyAdmin数据库管理" }
        ]
      },
      {
        name: "CMS系统",
        icon: "📝",
        color: "#13c2c2",
        fingerprints: [
          { name: "WordPress", keywords: ["wordpress", "wp"], fofa: "app=\"WordPress\"", hunter: "app.name=\"WordPress\"", quake: "app:\"WordPress\"", risk: "medium", description: "WordPress CMS" },
          { name: "ThinkPHP", keywords: ["thinkphp"], fofa: "app=\"ThinkPHP\"", hunter: "app.name=\"ThinkPHP\"", quake: "app:\"ThinkPHP\"", risk: "high", description: "ThinkPHP框架" }
        ]
      },
      {
        name: "源码/配置泄露",
        icon: "📂",
        color: "#eb2f96",
        fingerprints: [
          { name: ".git泄露", keywords: ["git", ".git"], fofa: "body=\"Index of /.git\"", hunter: "web.body=\"Index of /.git\"", quake: "body:\"Index of /.git\"", risk: "critical", description: ".git目录泄露" },
          { name: ".svn泄露", keywords: ["svn", ".svn"], fofa: "body=\"Index of /.svn\"", hunter: "web.body=\"Index of /.svn\"", quake: "body:\"Index of /.svn\"", risk: "critical", description: ".svn目录泄露" },
          { name: ".env泄露", keywords: ["env", ".env"], fofa: "body=\"APP_KEY=\"", hunter: "web.body=\"APP_KEY=\"", quake: "body:\"APP_KEY=\"", risk: "critical", description: ".env配置文件泄露" }
        ]
      },
      {
        name: "运维管理",
        icon: "🖥️",
        color: "#52c41a",
        fingerprints: [
          { name: "宝塔面板", keywords: ["宝塔", "bt"], fofa: "title=\"宝塔Linux面板\"", hunter: "web.title=\"宝塔Linux面板\"", quake: "title:\"宝塔Linux面板\"", risk: "high", description: "宝塔面板" },
          { name: "Grafana", keywords: ["grafana"], fofa: "app=\"Grafana\"", hunter: "web.title=\"Grafana\"", quake: "title:\"Grafana\"", risk: "high", description: "Grafana监控面板" }
        ]
      }
    ]
  };

  // 获取风险等级颜色
  const getRiskColor = (risk: string) => {
    switch (risk) {
      case 'critical': return '#f5222d';
      case 'high': return '#fa8c16';
      case 'medium': return '#faad14';
      case 'low': return '#52c41a';
      default: return '#8c8c8c';
    }
  };

  // 获取风险等级文本
  const getRiskText = (risk: string) => {
    switch (risk) {
      case 'critical': return '严重';
      case 'high': return '高危';
      case 'medium': return '中危';
      case 'low': return '低危';
      default: return '未知';
    }
  };

  // 判断是否是IP地址
  const isIP = (str: string): boolean => {
    const ipv4Regex = /^(\d{1,3}\.){3}\d{1,3}$/;
    return ipv4Regex.test(str);
  };

  // 复制到剪贴板
  const copyToClipboard = async (text: string, name: string) => {
    if (!text) {
      message.warning('没有内容可复制');
      return;
    }
    try {
      await navigator.clipboard.writeText(text);
      message.success(`${name}语法已复制`);
    } catch {
      const textarea = document.createElement('textarea');
      textarea.value = text;
      document.body.appendChild(textarea);
      textarea.select();
      document.execCommand('copy');
      document.body.removeChild(textarea);
      message.success(`${name}语法已复制`);
    }
  };

  // 渲染合并的语法生成器（域名/IP + Nday指纹）
  const renderCombinedSyntaxGenerator = () => {
    const data = ndayFingerprints || BUILTIN_NDAY_FINGERPRINTS;
    
    // 获取所有指纹（内置 + 自定义）
    const builtinFingerprints = data.categories.flatMap(cat => 
      cat.fingerprints.map(fp => ({ ...fp, isCustom: false }))
    );
    const allFingerprints = [...builtinFingerprints, ...customFingerprints.map(fp => ({ ...fp, isCustom: true }))];
    
    // 过滤指纹
    const filteredList = ndaySearchKeyword 
      ? allFingerprints.filter(fp => 
          fp.name.toLowerCase().includes(ndaySearchKeyword.toLowerCase()) ||
          fp.keywords.some(k => k.toLowerCase().includes(ndaySearchKeyword.toLowerCase()))
        )
      : allFingerprints;

    // 生成最终语法（域名/IP + 选中的指纹）
    const generateFinalSyntax = () => {
      const parts = { fofa: [] as string[], hunter: [] as string[], quake: [] as string[] };
      
      // 域名/IP部分
      const lines = syntaxInputs.split('\n').map(l => l.trim()).filter(l => l);
      if (lines.length > 0) {
        lines.forEach(item => {
          if (isIP(item)) {
            parts.fofa.push(`ip="${item}"`);
            parts.hunter.push(`ip="${item}"`);
            parts.quake.push(`ip:"${item}"`);
          } else {
            parts.fofa.push(`domain="${item}"`);
            parts.hunter.push(`domain="${item}"`);
            parts.quake.push(`domain:"${item}"`);
          }
        });
      }
      
      // Nday指纹部分
      selectedNdayList.forEach(name => {
        const fp = allFingerprints.find(f => f.name === name);
        if (fp) {
          parts.fofa.push(`(${fp.fofa})`);
          parts.hunter.push(`(${fp.hunter})`);
          parts.quake.push(`(${fp.quake})`);
        }
      });

      return {
        fofa: parts.fofa.join(' || '),
        hunter: parts.hunter.join(' || '),
        quake: parts.quake.join(' OR ')
      };
    };

    const finalSyntax = generateFinalSyntax();
    const hasContent = syntaxInputs.trim() || selectedNdayList.length > 0;
    
    return (
      <Card className="search-engine-card" style={{ padding: 12 }}>
        <Row gutter={16}>
          {/* 左侧：域名/IP输入 */}
          <Col span={6}>
            <div style={{ marginBottom: 8, color: '#36cfc9', fontSize: 12 }}>域名/IP（每行一个）</div>
            <Input.TextArea
              value={syntaxInputs}
              onChange={(e) => setSyntaxInputs(e.target.value)}
              placeholder={'example.com\n192.168.1.1'}
              rows={6}
              style={{ fontSize: 11, background: 'rgba(0,0,0,0.2)', border: '1px solid rgba(54,207,201,0.2)' }}
            />
          </Col>
          
          {/* 中间：Nday指纹选择 */}
          <Col span={10}>
            <div style={{ display: 'flex', gap: 8, marginBottom: 8, alignItems: 'center' }}>
              <span style={{ color: '#36cfc9', fontSize: 12 }}>Nday指纹</span>
              <Input
                placeholder="筛选"
                value={ndaySearchKeyword}
                onChange={(e) => setNdaySearchKeyword(e.target.value)}
                allowClear
                size="small"
                style={{ width: 100 }}
              />
              <span style={{ color: '#888', fontSize: 11 }}>已选{selectedNdayList.length}</span>
              <Button size="small" onClick={() => setSelectedNdayList([])} disabled={selectedNdayList.length === 0}>清空</Button>
              <Button size="small" onClick={() => setAddFpModalVisible(true)} type="dashed">+添加</Button>
            </div>
              <div style={{ 
              display: 'flex', 
              flexWrap: 'wrap', 
              gap: 4, 
              maxHeight: 130,
              overflowY: 'auto',
              padding: 6,
              background: 'rgba(0,0,0,0.2)',
              borderRadius: 4
            }}>
              {filteredList.map((fp: any) => {
                const isSelected = selectedNdayList.includes(fp.name);
                return (
                  <Tag
                    key={fp.name}
                    closable={fp.isCustom}
                    onClose={(e) => { e.preventDefault(); handleDeleteCustomFp(fp.name); }}
                    onClick={() => {
                      if (isSelected) {
                        setSelectedNdayList(prev => prev.filter(n => n !== fp.name));
                      } else {
                        setSelectedNdayList(prev => [...prev, fp.name]);
                      }
                    }}
                    style={{
                      cursor: 'pointer',
                      background: isSelected ? 'rgba(54, 207, 201, 0.3)' : fp.isCustom ? 'rgba(250, 140, 22, 0.2)' : 'rgba(255,255,255,0.08)',
                      border: isSelected ? '1px solid #36cfc9' : fp.isCustom ? '1px solid rgba(250, 140, 22, 0.5)' : '1px solid rgba(255,255,255,0.15)',
                      color: isSelected ? '#36cfc9' : fp.isCustom ? '#fa8c16' : '#aaa',
                      fontSize: 10,
                      padding: '1px 5px',
                      margin: 0,
                      lineHeight: '18px'
                    }}
                  >
                    {fp.name}
                  </Tag>
                );
              })}
            </div>
          </Col>
          
          {/* 右侧：生成结果 */}
          <Col span={8}>
            <div style={{ marginBottom: 8, color: '#36cfc9', fontSize: 12 }}>语法结果</div>
            {hasContent ? (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                <div>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 2 }}>
                    <span style={{ color: '#888', fontSize: 10 }}>FOFA</span>
                    <Button size="small" onClick={() => copyToClipboard(finalSyntax.fofa, 'FOFA')} style={{ fontSize: 10, padding: '0 4px', height: 18 }}>复制</Button>
                  </div>
                  <Input.TextArea value={finalSyntax.fofa} readOnly rows={2} style={{ fontSize: 10, background: 'rgba(0,0,0,0.3)' }} />
                </div>
                <div>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 2 }}>
                    <span style={{ color: '#888', fontSize: 10 }}>Hunter</span>
                    <Button size="small" onClick={() => copyToClipboard(finalSyntax.hunter, 'Hunter')} style={{ fontSize: 10, padding: '0 4px', height: 18 }}>复制</Button>
                  </div>
                  <Input.TextArea value={finalSyntax.hunter} readOnly rows={2} style={{ fontSize: 10, background: 'rgba(0,0,0,0.3)' }} />
                </div>
                <div>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 2 }}>
                    <span style={{ color: '#888', fontSize: 10 }}>Quake</span>
                    <Button size="small" onClick={() => copyToClipboard(finalSyntax.quake, 'Quake')} style={{ fontSize: 10, padding: '0 4px', height: 18 }}>复制</Button>
                  </div>
                  <Input.TextArea value={finalSyntax.quake} readOnly rows={2} style={{ fontSize: 10, background: 'rgba(0,0,0,0.3)' }} />
                </div>
              </div>
            ) : (
              <div style={{ textAlign: 'center', color: '#666', padding: 40, fontSize: 12 }}>
                输入域名/IP 或选择指纹
              </div>
            )}
          </Col>
        </Row>

        {/* 添加自定义指纹Modal */}
        <Modal
          title="添加自定义Nday指纹"
          open={addFpModalVisible}
          onOk={handleAddCustomFp}
          onCancel={() => setAddFpModalVisible(false)}
          okText="添加"
          cancelText="取消"
          width={500}
        >
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div>
              <div style={{ marginBottom: 4, fontSize: 12 }}>指纹名称 *</div>
              <Input 
                value={newFpForm.name} 
                onChange={(e) => setNewFpForm(prev => ({ ...prev, name: e.target.value }))}
                placeholder="如: Log4j RCE"
              />
            </div>
            <div>
              <div style={{ marginBottom: 4, fontSize: 12 }}>FOFA语法 *</div>
              <Input.TextArea 
                value={newFpForm.fofa} 
                onChange={(e) => setNewFpForm(prev => ({ ...prev, fofa: e.target.value }))}
                placeholder='如: body="log4j" || title="Log4j"'
                rows={2}
              />
            </div>
            <div>
              <div style={{ marginBottom: 4, fontSize: 12 }}>Hunter 语法（可选，自动转换）</div>
              <Input.TextArea 
                value={newFpForm.hunter} 
                onChange={(e) => setNewFpForm(prev => ({ ...prev, hunter: e.target.value }))}
                placeholder="留空则自动从FOFA语法转换"
                rows={2}
              />
            </div>
            <div>
              <div style={{ marginBottom: 4, fontSize: 12 }}>Quake 语法（可选，自动转换）</div>
              <Input.TextArea 
                value={newFpForm.quake} 
                onChange={(e) => setNewFpForm(prev => ({ ...prev, quake: e.target.value }))}
                placeholder="留空则自动从FOFA语法转换"
                rows={2}
              />
            </div>
          </div>
        </Modal>
      </Card>
    );
  };

  const tabItems = [
    {
      key: 'fofa',
      label: (
        <span className="search-engine-tab-label">
          <GlobalOutlined /> FOFA
        </span>
      ),
      children: renderSearchForm('fofa'),
    },
    {
      key: 'hunter',
      label: (
        <span className="search-engine-tab-label">
          <AimOutlined /> Hunter
        </span>
      ),
      children: renderSearchForm('hunter'),
    },
    {
      key: 'quark',
      label: (
        <span className="search-engine-tab-label">
          <GlobalOutlined /> Quake
        </span>
      ),
      children: renderSearchForm('quark'),
    },
    {
      key: 'shodan',
      label: (
        <span className="search-engine-tab-label">
          <EyeOutlined /> Shodan
        </span>
      ),
      children: renderSearchForm('shodan'),
    },
    {
      key: 'syntax',
      label: (
        <span className="search-engine-tab-label">
          <SettingOutlined /> 语法
        </span>
      ),
      children: renderCombinedSyntaxGenerator(),
    },
  ];

  const currentEngine = engineLabelMap[String(activeKey || 'fofa')] || String(activeKey || 'fofa').toUpperCase();
  const currentResultCount = getCurrentResults().length;
  const currentTotalCount = totalCounts[activeKey as keyof typeof totalCounts] || 0;

  return (
    <AppPageShell
      title="搜索引擎工作台"
      meta={
        <>
          <span>当前 {currentEngine}</span>
          <span>结果 {currentResultCount}</span>
          <span>总量 {currentTotalCount.toLocaleString()}</span>
        </>
      }
      badges={<Tag color={loading ? 'processing' : currentResultCount > 0 ? 'blue' : 'default'}>{loading ? '查询中' : currentResultCount > 0 ? '已载入' : '待命'}</Tag>}
    >
      <div className="app-page-fill">
        <Tabs
          activeKey={activeKey}
          onChange={setActiveKey}
          items={tabItems}
          tabBarStyle={{
            marginBottom: '0',
            borderBottom: '1px solid var(--border)'
          }}
          style={{ flex: 1, display: 'flex', flexDirection: 'column', overflow: 'hidden' }}
          className="full-height-tabs cyber-tabs app-dense-tabs app-full-tabs search-engine-tabs"
        />
      </div>

      {/* 导出数量选择对话框 */}
      <Modal
        title="导出数据"
        open={exportModalVisible}
        onOk={handleExportResults}
        onCancel={() => setExportModalVisible(false)}
        okText="开始导出"
        cancelText="取消"
        confirmLoading={exporting}
      >
        <div className="search-engine-export-panel">
          <p className="search-engine-export-total">
            总数据量：<strong>{totalCounts[activeKey as keyof typeof totalCounts]?.toLocaleString() || 0}</strong> 条
          </p>
          <p className="search-engine-export-label">选择导出数量：</p>
          <Slider
            min={100}
            max={Math.min(totalCounts[activeKey as keyof typeof totalCounts] || 10000, 1000000)}
            step={100}
            value={exportCount}
            onChange={(value) => setExportCount(value)}
            marks={{
              100: '100',
              10000: '1万',
              50000: '5万',
              100000: '10万',
              500000: '50万',
              1000000: '100万'
            }}
          />
          <div className="search-engine-export-count">
            <Input
              value={typeof exportCount === 'number' ? exportCount.toLocaleString() : exportCount}
              onChange={(e) => {
                const val = e.target.value.replace(/,/g, '');
                if (val === '') { setExportCount('' as any); return; }
                const num = parseInt(val);
                if (!isNaN(num)) setExportCount(num);
              }}
              onBlur={(e) => {
                const val = parseInt(e.target.value.replace(/,/g, ''));
                const max = Math.min(totalCounts[activeKey as keyof typeof totalCounts] || 10000, 10000000);
                if (isNaN(val) || val <= 0) setExportCount(10000);
                else setExportCount(Math.min(max, Math.max(100, val)));
              }}
              className="search-engine-export-input"
            />
            <span>条</span>
          </div>
          <p className="search-engine-export-hint">
            提示：导出大量数据可能需要较长时间，请耐心等待
          </p>
        </div>
      </Modal>
    </AppPageShell>
  );
}
