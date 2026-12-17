'use client';

import React, { useState, useEffect } from 'react';
import { 
  Card,
  Form,
  Input,
  Switch,
  Button,
  Divider,
  Row,
  Col,
  Tooltip,
  App
} from 'antd';
import { 
  SaveOutlined,
  QuestionCircleOutlined,
  LinkOutlined,
  CheckCircleOutlined,
  LoadingOutlined
} from '@ant-design/icons';
import apiService from '../../api/apiService';

const { TextArea, Password } = Input;

interface GlobalConfig {
  // 搜索引擎配置
  fofa: {
    api_key: string;
    email: string;
  };
  hunter: {
    api_key: string;
  };
  quark: {
    api_key: string;
  };
  shodan: {
    api_key: string;
  };
  // GitHub 配置
  github?: {
    token: string;
  };
  // DeepSeek AI 配置（用于文件泄露AI过滤）
  deepseek?: {
    api_key: string;
    base_url?: string;
  };
  // 子域名数据源配置
  subdomain_sources?: {
    censys?: { api_id: string; api_secret: string };
    securitytrails?: { api_key: string };
    virustotal?: { api_key: string };
    zoomeye?: { api_key: string };
    alienvault?: { api_key: string };
    threatbook?: { api_key: string };
    urlscan?: { api_key: string };
    binaryedge?: { api_key: string };
    leakix?: { api_key: string };
    onyphe?: { api_key: string };
    certspotter?: { api_key: string };
    spyse?: { api_key: string };
    whoisxml?: { api_key: string };
    viewdns?: { api_key: string };
    publicwww?: { api_key: string };
    greynoise?: { api_key: string };
  };
  // 工具全局配置
  global: {
    max_threads: number;
    default_timeout: number;
    retry_times: number;
    delay_between_requests: number;
  };
  // 代理配置
  proxy: {
    enabled: boolean;
    http_proxy: string;
    https_proxy: string;
  };
  // DNS枚举配置
  dns_enumeration?: {
    enabled: boolean;
    concurrency: number;
  };
  // 杂工具联动配置
  misc_tools?: {
    port_scan_to_brute_force?: boolean;
  };
  // 子公司数据源配置（与子公司查询页面共享）
  subsidiary?: {
    tianyancha?: {
      cookie: string;
      tycid: string;
      base_url: string;
    };
    aiqicha?: {
      cookie: string;
      base_url: string;
    };
    riskbird?: {
      cookie: string;
      base_url: string;
    };
  };
}

export default function GlobalConfiguration() {
  const { message } = App.useApp();
  const [form] = Form.useForm();
  const [loading, setLoading] = useState(false);
  const [saveLoading, setSaveLoading] = useState(false);
  // 🔥 API Key 测试状态
  const [testingKey, setTestingKey] = useState<string | null>(null);
  // 🔥 代理测试状态
  const [testingProxy, setTestingProxy] = useState(false);

  // 🔥 测试 API Key
  const handleTestAPIKey = async (type: 'fofa' | 'hunter' | 'quark' | 'deepseek' | 'zhipu') => {
    const values = form.getFieldsValue();
    let apiKey = '';
    let email = '';

    switch (type) {
      case 'fofa':
        apiKey = values.fofa?.api_key || '';
        email = values.fofa?.email || '';
        if (!apiKey || !email) {
          message.warning('请先填写 FOFA Email 和 API Key');
          return;
        }
        break;
      case 'hunter':
        apiKey = values.hunter?.api_key || '';
        if (!apiKey) {
          message.warning('请先填写 Hunter API Key');
          return;
        }
        break;
      case 'quark':
        apiKey = values.quark?.api_key || '';
        if (!apiKey) {
          message.warning('请先填写 Quark API Key');
          return;
        }
        break;
      case 'deepseek':
        apiKey = values.deepseek?.api_key || '';
        if (!apiKey) {
          message.warning('请先填写 DeepSeek API Key');
          return;
        }
        break;
      case 'zhipu':
        apiKey = values.zhipu?.api_key || '';
        if (!apiKey) {
          message.warning('请先填写 智谱AI API Key');
          return;
        }
        break;
    }

    setTestingKey(type);
    try {
      const result = await apiService.settings.testAPIKey(type, apiKey, email);
      if (result.success) {
        let infoStr = '';
        if (result.info) {
          const info = result.info;
          if (type === 'fofa' && info.fcoin !== undefined) {
            infoStr = ` (F币: ${info.fcoin}, VIP: ${info.is_vip ? '是' : '否'})`;
          } else if (type === 'hunter' && info.rest_quota !== undefined) {
            infoStr = ` (剩余配额: ${info.rest_quota})`;
          } else if (type === 'quark' && info.month_remaining !== undefined) {
            infoStr = ` (月剩余: ${info.month_remaining})`;
          }
        }
        message.success(`✅ ${result.message}${infoStr}`);
      } else {
        message.error(`❌ ${result.message}`);
      }
    } catch (error: any) {
      message.error(`测试失败: ${error.message || '未知错误'}`);
    } finally {
      setTestingKey(null);
    }
  };

  // 🔥 测试代理连通性
  const handleTestProxy = async () => {
    const values = form.getFieldsValue();
    const proxyUrl = values.proxy?.http_proxy || '';
    if (!proxyUrl) {
      message.warning('请先填写代理地址');
      return;
    }
    setTestingProxy(true);
    try {
      const resp = await apiService.settings.testProxy(proxyUrl);
      const data = resp?.data || resp;
      if (data.success) {
        message.success('✅ 代理连接正常');
      } else {
        message.error(`❌ ${data.message || '代理连接失败'}`);
      }
    } catch (error: any) {
      message.error(`代理测试失败: ${error.message || '未知错误'}`);
    } finally {
      setTestingProxy(false);
    }
  };

  useEffect(() => {
    loadConfiguration();
    loadSubsidiaryConfig();
  }, []);

  // 加载子公司数据源配置
  const loadSubsidiaryConfig = async () => {
    try {
      const response = await apiService.subsidiary.getConfig();
      if (response.success && response.configs) {
        form.setFieldsValue({
          subsidiary: {
            tianyancha: {
              cookie: response.configs.tianyancha?.cookie || '',
              tycid: response.configs.tianyancha?.tycid || '',
              base_url: response.configs.tianyancha?.base_url || '',
            },
            aiqicha: {
              cookie: response.configs.aiqicha?.cookie || '',
              base_url: response.configs.aiqicha?.base_url || '',
            },
            riskbird: {
              cookie: response.configs.riskbird?.cookie || '',
              base_url: response.configs.riskbird?.base_url || '',
            },
          },
        });
      }
    } catch (error) {
      console.error('加载子公司配置失败:', error);
    }
  };

  const loadConfiguration = async () => {
    setLoading(true);
    try {
      const response = await apiService.settings.getGlobalConfig();
      console.log('📥 获取全局配置响应:', response);
      
      // 检查响应格式并提取配置
      // 后端返回格式: { success: true, data: { info_gathering?: {...}, fofa?: {...}, ... } }
      let configData = null;
      if (response.data && response.data.success && response.data.data) {
        configData = response.data.data;
      } else if (response.success && response.data) {
        configData = response.data;
      } else if (response.data) {
        configData = response.data;
      }

      // 尝试从 info_gathering 字段获取，或直接使用顶层配置
      let infoGatheringConfig = null;
      if (configData?.info_gathering) {
        infoGatheringConfig = configData.info_gathering;
      } else if (configData?.fofa || configData?.hunter || configData?.quark || configData?.shodan) {
        // 配置直接在顶层
        infoGatheringConfig = configData;
      }

      if (infoGatheringConfig) {
        console.log('📋 设置信息收集配置数据:', infoGatheringConfig);
        form.setFieldsValue(infoGatheringConfig);
      } else {
        console.log('⚠️ 未找到信息收集配置，使用默认配置');
        // 后备模拟配置
        const mockConfig: GlobalConfig = {
        fofa: {
          api_key: '',
          email: ''
        },
        hunter: {
          api_key: ''
        },
        quark: {
          api_key: ''
        },
        shodan: {
          api_key: ''
        },
        global: {
          max_threads: 10,
          default_timeout: 30,
          retry_times: 3,
          delay_between_requests: 1000
        },
        proxy: {
          enabled: false,
          http_proxy: '',
          https_proxy: ''
        }
        };
        form.setFieldsValue(mockConfig);
      }
    } catch (error) {
      console.error('加载配置失败:', error);
      // 使用模拟配置作为后备
      const mockConfig: GlobalConfig = {
        fofa: { api_key: '', email: '' },
        hunter: { api_key: '' },
        quark: { api_key: '' },
        shodan: { api_key: '' },
        global: { max_threads: 10, default_timeout: 30, retry_times: 3, delay_between_requests: 1000 },
        proxy: { enabled: false, http_proxy: '', https_proxy: '' }
      };
      form.setFieldsValue(mockConfig);
      message.warning('连接后端失败，使用默认配置');
    } finally {
      setLoading(false);
    }
  };

  const handleSave = async (values: GlobalConfig) => {
    console.log('🚀 handleSave 函数被调用，开始保存配置');
    console.log('📋 接收到的配置数据:', values);
    setSaveLoading(true);
    try {
      // 保存信息收集配置（直接保存到顶层，不嵌套在 info_gathering 下）
      const { subsidiary, ...infoGatheringConfig } = values;
      console.log('📤 发送保存配置请求:', infoGatheringConfig);
      const response = await apiService.settings.saveGlobalConfig(infoGatheringConfig);
      console.log('📥 保存配置响应:', response);
      
      // 保存子公司数据源配置（如果存在）
      if (subsidiary) {
        try {
          const subsidiaryPayload = {
            tianyancha: {
              cookie: subsidiary.tianyancha?.cookie || '',
              tycid: subsidiary.tianyancha?.tycid || '',
              base_url: subsidiary.tianyancha?.base_url || '',
            },
            aiqicha: {
              cookie: subsidiary.aiqicha?.cookie || '',
              base_url: subsidiary.aiqicha?.base_url || '',
            },
            riskbird: {
              cookie: subsidiary.riskbird?.cookie || '',
              base_url: subsidiary.riskbird?.base_url || '',
            },
          };
          const subsidiaryResponse = await apiService.subsidiary.updateConfig(subsidiaryPayload as any);
          if (subsidiaryResponse.success) {
            console.log('✅ 子公司配置保存成功');
          } else {
            console.warn('⚠️ 子公司配置保存失败:', subsidiaryResponse.message);
          }
        } catch (subsidiaryError) {
          console.error('保存子公司配置失败:', subsidiaryError);
        }
      }
      
      // 检查响应状态并显示适当的消息
      if (response.data && response.data.success) {
        message.success('✅ 配置保存成功');
        console.log('✅ 保存成功，显示成功消息');
      } else if (response.status === 200) {
        // 处理HTTP 200状态的情况
        message.success('✅ 配置保存成功');
        console.log('✅ 保存成功，显示成功消息');
      } else {
        const errorMsg = response.data?.message || '未知错误';
        message.error(`❌ 配置保存失败: ${errorMsg}`);
        console.error('❌ 保存失败，显示错误消息:', errorMsg);
      }
    } catch (error: any) {
      console.error('保存配置失败:', error);
      const errorMsg = error.response?.data?.message || error.message || '保存失败';
      message.error(`❌ 配置保存失败: ${errorMsg}`);
    } finally {
      setSaveLoading(false);
    }
  };

  return (
    <div className="app-page-scroll global-config-shell">
      <div className="app-toolbar-row app-toolbar-row-borderless global-config-header">
        <div className="app-toolbar-cluster global-config-header-copy">
          <span className="tool-sidebar-note">搜索引擎、数据源、代理与联动参数在这里统一维护</span>
        </div>
        <Button 
          type="primary"
          icon={<SaveOutlined />}
          loading={saveLoading}
          onClick={() => {
            console.log('🔘 点击保存配置按钮');
            form.validateFields()
              .then((values) => {
                console.log('✅ 表单验证通过，提交数据:', values);
                form.submit();
              })
              .catch((errorInfo) => {
                console.error('❌ 表单验证失败:', errorInfo);
                message.error('表单验证失败，请检查必填项');
              });
          }}
          className="tool-page-primary-btn global-config-save-btn"
        >
          保存配置
        </Button>
      </div>

      <Form
        form={form}
        layout="vertical"
        onFinish={handleSave}
        scrollToFirstError
        className="global-config-form"
      >
        {/* 搜索引擎配置 - 统一对齐布局 */}
        <Card
          title="搜索引擎配置"
          size="small"
          className="tool-sidebar-card global-config-card"
          style={{ marginBottom: '16px' }}
        >
          {/* FOFA 配置 */}
          <Row gutter={12} align="middle" style={{ marginBottom: '12px' }}>
            <Col style={{ width: '220px', minWidth: '220px', display: 'flex', alignItems: 'center', height: '24px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '4px', width: '150px' }}>
                <Tooltip title="https://fofa.info">
                  <span className="global-config-label" style={{ fontWeight: 600, fontSize: '13px', cursor: 'help' }}>FOFA</span>
                </Tooltip>
                <Tooltip title="打开官网">
                  <LinkOutlined 
                    className="global-config-muted"
                    style={{ fontSize: '12px', cursor: 'pointer' }} 
                    onClick={() => window.open('https://fofa.info', '_blank')}
                  />
                </Tooltip>
              </div>
              <span className="global-config-muted" style={{ fontSize: '12px', marginLeft: 'auto' }}>Email:</span>
            </Col>
            <Col style={{ width: '200px', minWidth: '200px' }}>
              <Form.Item name={['fofa', 'email']} rules={[{ type: 'email', message: '请输入有效的邮箱地址' }]} style={{ marginBottom: 0, width: '100%' }}>
                <Input placeholder="your@email.com" size="small" />
              </Form.Item>
            </Col>
            <Col style={{ width: '70px', minWidth: '70px', display: 'flex', alignItems: 'center', justifyContent: 'flex-end', height: '24px' }}><span className="global-config-muted" style={{ fontSize: '12px' }}>API Key:</span></Col>
            <Col flex="auto">
              <Form.Item name={['fofa', 'api_key']} style={{ marginBottom: 0, width: '100%' }}>
                <Password placeholder="请输入FOFA API Key" size="small" />
              </Form.Item>
            </Col>
            <Col style={{ width: '60px', minWidth: '60px' }}>
              <Button 
                size="small" 
                type="link"
                icon={testingKey === 'fofa' ? <LoadingOutlined /> : <CheckCircleOutlined />}
                loading={testingKey === 'fofa'}
                onClick={() => handleTestAPIKey('fofa')}
                style={{ padding: '0 4px' }}
              >
                测试
              </Button>
            </Col>
          </Row>

          {/* Hunter 配置 */}
          <Row gutter={12} align="middle" style={{ marginBottom: '12px' }}>
            <Col style={{ width: '220px', minWidth: '220px', display: 'flex', alignItems: 'center', height: '24px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '4px', width: '150px' }}>
                <Tooltip title="https://hunter.qianxin.com">
                  <span className="global-config-label" style={{ fontWeight: 600, fontSize: '13px', cursor: 'help' }}>Hunter (鹰图)</span>
                </Tooltip>
                <Tooltip title="打开官网">
                  <LinkOutlined 
                    className="global-config-muted"
                    style={{ fontSize: '12px', cursor: 'pointer' }} 
                    onClick={() => window.open('https://hunter.qianxin.com', '_blank')}
                  />
                </Tooltip>
              </div>
              <span className="global-config-muted" style={{ fontSize: '12px', marginLeft: 'auto' }}>API Key:</span>
            </Col>
            <Col flex="auto">
              <Form.Item name={['hunter', 'api_key']} style={{ marginBottom: 0, width: '100%' }}>
                <Password placeholder="请输入Hunter API Key" size="small" />
              </Form.Item>
            </Col>
            <Col style={{ width: '60px', minWidth: '60px' }}>
              <Button 
                size="small" 
                type="link"
                icon={testingKey === 'hunter' ? <LoadingOutlined /> : <CheckCircleOutlined />}
                loading={testingKey === 'hunter'}
                onClick={() => handleTestAPIKey('hunter')}
                style={{ padding: '0 4px' }}
              >
                测试
              </Button>
            </Col>
          </Row>

          {/* Quark 配置 */}
          <Row gutter={12} align="middle" style={{ marginBottom: '12px' }}>
            <Col style={{ width: '220px', minWidth: '220px', display: 'flex', alignItems: 'center', height: '24px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '4px', width: '150px' }}>
                <Tooltip title="https://quake.360.cn">
                  <span className="global-config-label" style={{ fontWeight: 600, fontSize: '13px', cursor: 'help' }}>Quark (360空间测绘)</span>
                </Tooltip>
                <Tooltip title="打开官网">
                  <LinkOutlined 
                    className="global-config-muted"
                    style={{ fontSize: '12px', cursor: 'pointer' }} 
                    onClick={() => window.open('https://quake.360.cn', '_blank')}
                  />
                </Tooltip>
              </div>
              <span className="global-config-muted" style={{ fontSize: '12px', marginLeft: 'auto' }}>API Key:</span>
            </Col>
            <Col flex="auto">
              <Form.Item name={['quark', 'api_key']} style={{ marginBottom: 0, width: '100%' }}>
                <Password placeholder="请输入Quark API Key" size="small" />
              </Form.Item>
            </Col>
            <Col style={{ width: '60px', minWidth: '60px' }}>
              <Button 
                size="small" 
                type="link"
                icon={testingKey === 'quark' ? <LoadingOutlined /> : <CheckCircleOutlined />}
                loading={testingKey === 'quark'}
                onClick={() => handleTestAPIKey('quark')}
                style={{ padding: '0 4px' }}
              >
                测试
              </Button>
            </Col>
          </Row>

          {/* Shodan 配置 */}
          <Row gutter={12} align="middle" style={{ marginBottom: '12px' }}>
            <Col style={{ width: '220px', minWidth: '220px', display: 'flex', alignItems: 'center', height: '24px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '4px', width: '150px' }}>
                <Tooltip title="https://www.shodan.io">
                  <span className="global-config-label" style={{ fontWeight: 600, fontSize: '13px', cursor: 'help' }}>Shodan</span>
                </Tooltip>
                <Tooltip title="打开官网">
                  <LinkOutlined 
                    className="global-config-muted"
                    style={{ fontSize: '12px', cursor: 'pointer' }} 
                    onClick={() => window.open('https://www.shodan.io', '_blank')}
                  />
                </Tooltip>
              </div>
              <span className="global-config-muted" style={{ fontSize: '12px', marginLeft: 'auto' }}>API Key:</span>
            </Col>
            <Col flex="auto">
              <Form.Item name={['shodan', 'api_key']} style={{ marginBottom: 0, width: '100%' }}>
                <Password placeholder="请输入Shodan API Key" size="small" />
              </Form.Item>
            </Col>
          </Row>

          {/* GitHub Token 配置 */}
          <Row gutter={12} align="middle" style={{ marginBottom: '12px' }}>
            <Col style={{ width: '220px', minWidth: '220px', display: 'flex', alignItems: 'center', height: '24px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '4px', width: '150px' }}>
                <Tooltip title="https://github.com/settings/tokens">
                  <span className="global-config-label" style={{ fontWeight: 600, fontSize: '13px', cursor: 'help' }}>GitHub (泄露扫描)</span>
                </Tooltip>
                <Tooltip title="打开Token设置">
                  <LinkOutlined 
                    className="global-config-muted"
                    style={{ fontSize: '12px', cursor: 'pointer' }} 
                    onClick={() => window.open('https://github.com/settings/tokens', '_blank')}
                  />
                </Tooltip>
              </div>
              <span className="global-config-muted" style={{ fontSize: '12px', marginLeft: 'auto' }}>Token:</span>
            </Col>
            <Col flex="auto">
              <Form.Item name={['github', 'token']} style={{ marginBottom: 0, width: '100%' }}>
                <Password placeholder="GitHub Personal Access Token (用于泄露扫描，提高API速率限制)" size="small" />
              </Form.Item>
            </Col>
          </Row>

          {/* DeepSeek AI 配置 */}
          <Row gutter={12} align="middle">
            <Col style={{ width: '220px', minWidth: '220px', display: 'flex', alignItems: 'center', height: '24px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '4px', width: '150px' }}>
                <Tooltip title="https://platform.deepseek.com">
                  <span className="global-config-label" style={{ fontWeight: 600, fontSize: '13px', cursor: 'help' }}>DeepSeek (AI过滤)</span>
                </Tooltip>
                <Tooltip title="打开官网获取API Key">
                  <LinkOutlined 
                    className="global-config-muted"
                    style={{ fontSize: '12px', cursor: 'pointer' }} 
                    onClick={() => window.open('https://platform.deepseek.com', '_blank')}
                  />
                </Tooltip>
              </div>
              <span className="global-config-muted" style={{ fontSize: '12px', marginLeft: 'auto' }}>API Key:</span>
            </Col>
            <Col flex="auto">
              <Form.Item name={['deepseek', 'api_key']} style={{ marginBottom: 0, width: '100%' }}>
                <Password placeholder="DeepSeek API Key (用于文件泄露扫描的AI智能路径过滤)" size="small" />
              </Form.Item>
            </Col>
            <Col style={{ width: '60px', minWidth: '60px' }}>
              <Button 
                size="small" 
                type="link"
                icon={testingKey === 'deepseek' ? <LoadingOutlined /> : <CheckCircleOutlined />}
                loading={testingKey === 'deepseek'}
                onClick={() => handleTestAPIKey('deepseek')}
                style={{ padding: '0 4px' }}
              >
                测试
              </Button>
            </Col>
          </Row>

          {/* 智谱AI 配置 - DeepSeek额度不足时的备用 */}
          <Row gutter={12} align="middle" style={{ marginBottom: '12px' }}>
            <Col style={{ width: '240px', minWidth: '240px', display: 'flex', alignItems: 'center', height: '24px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '4px', width: '180px' }}>
                <Tooltip title="https://open.bigmodel.cn - DeepSeek额度不足时自动切换">
                  <span className="global-config-label" style={{ fontWeight: 600, fontSize: '13px', cursor: 'help' }}>智谱AI (备用)</span>
                </Tooltip>
                <Tooltip title="打开官网获取API Key">
                  <LinkOutlined 
                    className="global-config-muted"
                    style={{ fontSize: '12px', cursor: 'pointer' }} 
                    onClick={() => window.open('https://open.bigmodel.cn', '_blank')}
                  />
                </Tooltip>
              </div>
              <span className="global-config-muted" style={{ fontSize: '12px', marginLeft: 'auto' }}>API Key:</span>
            </Col>
            <Col flex="auto">
              <Form.Item name={['zhipu', 'api_key']} style={{ marginBottom: 0, width: '100%' }}>
                <Password placeholder="智谱AI API Key (DeepSeek额度不足时自动切换)" size="small" />
              </Form.Item>
            </Col>
            <Col style={{ width: '60px', minWidth: '60px' }}>
              <Button 
                size="small" 
                type="link"
                icon={testingKey === 'zhipu' ? <LoadingOutlined /> : <CheckCircleOutlined />}
                loading={testingKey === 'zhipu'}
                onClick={() => handleTestAPIKey('zhipu')}
                style={{ padding: '0 4px' }}
              >
                测试
              </Button>
            </Col>
          </Row>
        </Card>

        {/* 子域名数据源配置 - 统一对齐布局 */}
        <Card
          title="子域名数据源配置"
          size="small"
          className="tool-sidebar-card global-config-card"
          style={{ marginBottom: '16px' }}
        >
          {/* Censys 配置 */}
          <Row gutter={12} align="middle" style={{ marginBottom: '12px' }}>
            <Col style={{ width: '240px', minWidth: '240px', display: 'flex', alignItems: 'center', height: '24px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '4px', width: '180px' }}>
                <Tooltip title="https://censys.io">
                  <span className="global-config-label" style={{ fontWeight: 600, fontSize: '13px', cursor: 'help' }}>Censys (证书透明度)</span>
                </Tooltip>
                <Tooltip title="打开官网">
                  <LinkOutlined 
                    className="global-config-muted"
                    style={{ fontSize: '12px', cursor: 'pointer' }} 
                    onClick={() => window.open('https://censys.io', '_blank')}
                  />
                </Tooltip>
              </div>
              <span className="global-config-muted" style={{ fontSize: '12px', marginLeft: 'auto' }}>API ID:</span>
            </Col>
            <Col style={{ width: '180px', minWidth: '180px' }}>
              <Form.Item name={['subdomain_sources', 'censys', 'api_id']} style={{ marginBottom: 0, width: '100%' }}>
                <Input placeholder="请输入Censys API ID" size="small" />
              </Form.Item>
            </Col>
            <Col style={{ width: '80px', minWidth: '80px', display: 'flex', alignItems: 'center', justifyContent: 'flex-end', height: '24px' }}><span className="global-config-muted" style={{ fontSize: '12px' }}>API Secret:</span></Col>
            <Col flex="auto">
              <Form.Item name={['subdomain_sources', 'censys', 'api_secret']} style={{ marginBottom: 0, width: '100%' }}>
                <Password placeholder="请输入Censys API Secret" size="small" />
              </Form.Item>
            </Col>
          </Row>

          {/* SecurityTrails 配置 */}
          <Row gutter={12} align="middle" style={{ marginBottom: '12px' }}>
            <Col style={{ width: '240px', minWidth: '240px', display: 'flex', alignItems: 'center', height: '24px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '4px', width: '180px' }}>
                <Tooltip title="https://securitytrails.com">
                  <span className="global-config-label" style={{ fontWeight: 600, fontSize: '13px', cursor: 'help' }}>SecurityTrails (DNS历史)</span>
                </Tooltip>
                <Tooltip title="打开官网">
                  <LinkOutlined 
                    className="global-config-muted"
                    style={{ fontSize: '12px', cursor: 'pointer' }} 
                    onClick={() => window.open('https://securitytrails.com', '_blank')}
                  />
                </Tooltip>
              </div>
              <span className="global-config-muted" style={{ fontSize: '12px', marginLeft: 'auto' }}>API Key:</span>
            </Col>
            <Col flex="auto">
              <Form.Item name={['subdomain_sources', 'securitytrails', 'api_key']} style={{ marginBottom: 0, width: '100%' }}>
                <Password placeholder="请输入SecurityTrails API Key" size="small" />
              </Form.Item>
            </Col>
          </Row>

          {/* VirusTotal 配置 */}
          <Row gutter={12} align="middle" style={{ marginBottom: '12px' }}>
            <Col style={{ width: '240px', minWidth: '240px', display: 'flex', alignItems: 'center', height: '24px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '4px', width: '180px' }}>
                <Tooltip title="https://www.virustotal.com">
                  <span className="global-config-label" style={{ fontWeight: 600, fontSize: '13px', cursor: 'help' }}>VirusTotal (DNS记录)</span>
                </Tooltip>
                <Tooltip title="打开官网">
                  <LinkOutlined 
                    className="global-config-muted"
                    style={{ fontSize: '12px', cursor: 'pointer' }} 
                    onClick={() => window.open('https://www.virustotal.com', '_blank')}
                  />
                </Tooltip>
              </div>
              <span className="global-config-muted" style={{ fontSize: '12px', marginLeft: 'auto' }}>API Key:</span>
            </Col>
            <Col flex="auto">
              <Form.Item name={['subdomain_sources', 'virustotal', 'api_key']} style={{ marginBottom: 0, width: '100%' }}>
                <Password placeholder="请输入VirusTotal API Key" size="small" />
              </Form.Item>
            </Col>
          </Row>

          {/* ZoomEye 配置 */}
          <Row gutter={12} align="middle" style={{ marginBottom: '12px' }}>
            <Col style={{ width: '240px', minWidth: '240px', display: 'flex', alignItems: 'center', height: '24px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '4px', width: '180px' }}>
                <Tooltip title="https://www.zoomeye.org">
                  <span className="global-config-label" style={{ fontWeight: 600, fontSize: '13px', cursor: 'help' }}>ZoomEye (网络测绘)</span>
                </Tooltip>
                <Tooltip title="打开官网">
                  <LinkOutlined 
                    className="global-config-muted"
                    style={{ fontSize: '12px', cursor: 'pointer' }} 
                    onClick={() => window.open('https://www.zoomeye.org', '_blank')}
                  />
                </Tooltip>
              </div>
              <span className="global-config-muted" style={{ fontSize: '12px', marginLeft: 'auto' }}>API Key:</span>
            </Col>
            <Col flex="auto">
              <Form.Item name={['subdomain_sources', 'zoomeye', 'api_key']} style={{ marginBottom: 0, width: '100%' }}>
                <Password placeholder="请输入ZoomEye API Key" size="small" />
              </Form.Item>
            </Col>
          </Row>

          {/* AlienVault OTX 配置 */}
          <Row gutter={12} align="middle" style={{ marginBottom: '12px' }}>
            <Col style={{ width: '240px', minWidth: '240px', display: 'flex', alignItems: 'center', height: '24px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '4px', width: '180px' }}>
                <Tooltip title="https://otx.alienvault.com">
                  <span className="global-config-label" style={{ fontWeight: 600, fontSize: '13px', cursor: 'help' }}>AlienVault OTX (威胁情报)</span>
                </Tooltip>
                <Tooltip title="打开官网">
                  <LinkOutlined 
                    className="global-config-muted"
                    style={{ fontSize: '12px', cursor: 'pointer' }} 
                    onClick={() => window.open('https://otx.alienvault.com', '_blank')}
                  />
                </Tooltip>
              </div>
              <span className="global-config-muted" style={{ fontSize: '12px', marginLeft: 'auto' }}>API Key:</span>
            </Col>
            <Col flex="auto">
              <Form.Item name={['subdomain_sources', 'alienvault', 'api_key']} style={{ marginBottom: 0, width: '100%' }}>
                <Password placeholder="请输入AlienVault OTX API Key" size="small" />
              </Form.Item>
            </Col>
          </Row>

          <Divider className="global-config-divider" style={{ margin: '12px 0' }} />

          <div className="global-config-hint-panel" style={{ fontSize: '11px', padding: '8px 12px', borderRadius: '4px' }}>
            <div style={{ marginBottom: '4px', fontWeight: 600 }}>💡 免费数据源 (无需API Key):</div>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px', marginTop: '8px' }}>
              <span className="global-config-tag" style={{ padding: '2px 8px', borderRadius: '3px' }}>crt.sh</span>
              <span className="global-config-tag" style={{ padding: '2px 8px', borderRadius: '3px' }}>DNSdumpster</span>
              <span className="global-config-tag" style={{ padding: '2px 8px', borderRadius: '3px' }}>HackerTarget</span>
              <span className="global-config-tag" style={{ padding: '2px 8px', borderRadius: '3px' }}>RapidDNS</span>
              <span className="global-config-tag" style={{ padding: '2px 8px', borderRadius: '3px' }}>ThreatMiner</span>
              <span className="global-config-tag" style={{ padding: '2px 8px', borderRadius: '3px' }}>BGPView</span>
            </div>
            <div className="global-config-muted" style={{ marginTop: '8px', fontSize: '10px' }}>
              这些数据源会自动启用，无需配置API Key
            </div>
          </div>
        </Card>

        {/* 代理配置 */}
        <Card 
          title="代理配置" 
          size="small"
          className="tool-sidebar-card global-config-card"
        >
          <Row gutter={12} align="middle">
            <Col style={{ width: '100px', minWidth: '100px', display: 'flex', alignItems: 'center', height: '24px' }}>
              <Form.Item name={['proxy', 'enabled']} valuePropName="checked" style={{ marginBottom: 0 }}>
                <Switch checkedChildren="启用代理" unCheckedChildren="禁用代理" />
              </Form.Item>
            </Col>
            <Col style={{ width: '80px', minWidth: '80px', display: 'flex', alignItems: 'center', height: '24px' }}>
              <span className="global-config-muted" style={{ fontSize: '12px' }}>代理地址:</span>
            </Col>
            <Col flex="auto">
              <Form.Item name={['proxy', 'http_proxy']} style={{ marginBottom: 0, width: '100%' }}>
                <Input placeholder="http://127.0.0.1:7890 或 socks5://127.0.0.1:1080" size="small" />
              </Form.Item>
            </Col>
            <Col style={{ width: '60px', minWidth: '60px' }}>
              <Button 
                size="small" 
                type="link"
                icon={testingProxy ? <LoadingOutlined /> : <CheckCircleOutlined />}
                loading={testingProxy}
                onClick={handleTestProxy}
                style={{ padding: '0 4px' }}
              >
                测试
              </Button>
            </Col>
          </Row>
          <div className="global-config-muted" style={{ fontSize: '10px', marginTop: '6px', paddingLeft: '4px' }}>
            支持 http://、https://、socks5:// 代理协议,HTTP和HTTPS请求都会使用此代理
          </div>
        </Card>

        {/* DNS枚举配置 */}
        <Card 
          title={
            <span>
              DNS枚举配置 
              <Tooltip title="使用自我成长的字典进行DNS爆破，字典会从每次收集到的子域名中自动学习新前缀">
                <QuestionCircleOutlined className="global-config-muted" style={{ marginLeft: 8, fontSize: '14px' }} />
              </Tooltip>
            </span>
          }
          size="small"
          className="tool-sidebar-card global-config-card"
          style={{ marginTop: 16 }}
        >
          <Row gutter={12} align="middle">
            <Col style={{ width: '180px', minWidth: '180px', display: 'flex', alignItems: 'center', height: '24px' }}>
              <Form.Item name={['dns_enumeration', 'enabled']} valuePropName="checked" style={{ marginBottom: 0 }}>
                <Switch 
                  checkedChildren="启用枚举" 
                  unCheckedChildren="禁用枚举"
                  style={{ width: 90 }}
                />
              </Form.Item>
              <span className="global-config-muted" style={{ fontSize: '12px', marginLeft: 'auto' }}>并发数:</span>
            </Col>
            <Col style={{ width: '120px', minWidth: '120px' }}>
              <Form.Item name={['dns_enumeration', 'concurrency']} style={{ marginBottom: 0, width: '100%' }}>
                <Input 
                  placeholder="100" 
                  size="small" 
                  style={{ width: '100%' }}
                />
              </Form.Item>
            </Col>
            <Col flex="auto" style={{ display: 'flex', alignItems: 'center', height: '24px' }}>
              <span className="global-config-muted" style={{ fontSize: '12px' }}>
                💡 字典位置: yokantest2/data/subdomain_dict.txt
              </span>
            </Col>
          </Row>
        </Card>

        {/* 杂工具联动配置 */}
        <Card title="杂工具联动配置" size="small" className="tool-sidebar-card global-config-card" style={{ marginTop: 16 }}>
          <Row gutter={12} align="middle">
            <Col style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
              <Form.Item name={['misc_tools', 'port_scan_to_brute_force']} valuePropName="checked" style={{ marginBottom: 0 }}>
                <Switch checkedChildren="开启" unCheckedChildren="关闭" />
              </Form.Item>
              <span style={{ fontSize: 13 }}>端口扫描 → 密码爆破 联动按钮</span>
              <Tooltip title="开启后，端口扫描结果表格中每行会显示「爆破」按钮，可一键将目标发送到密码爆破页面">
                <QuestionCircleOutlined className="global-config-muted" style={{ fontSize: 14 }} />
              </Tooltip>
            </Col>
          </Row>
        </Card>

        {/* 子公司数据源配置 - 统一对齐布局 */}
        <Card
          title="子公司数据源配置"
          size="small"
          className="tool-sidebar-card global-config-card"
          style={{ marginTop: 16 }}
        >
          {/* 天眼查配置 */}
          <Row gutter={12} align="middle" style={{ marginBottom: '12px' }}>
            <Col style={{ width: '180px', minWidth: '180px', display: 'flex', alignItems: 'center', height: '24px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '4px', width: '120px' }}>
                <Tooltip title="https://www.tianyancha.com">
                  <span className="global-config-label" style={{ fontWeight: 600, fontSize: '13px', cursor: 'help' }}>天眼查</span>
                </Tooltip>
                <Tooltip title="打开官网">
                  <LinkOutlined 
                    className="global-config-muted"
                    style={{ fontSize: '12px', cursor: 'pointer' }} 
                    onClick={() => window.open('https://www.tianyancha.com', '_blank')}
                  />
                </Tooltip>
              </div>
              <span className="global-config-muted" style={{ fontSize: '12px', marginLeft: 'auto' }}>Cookie:</span>
            </Col>
            <Col style={{ width: '300px', minWidth: '300px' }}>
              <Form.Item name={['subsidiary', 'tianyancha', 'cookie']} style={{ marginBottom: 0, width: '100%' }}>
                <Password placeholder="粘贴浏览器获取的整串 Cookie" size="small" />
              </Form.Item>
            </Col>
            <Col style={{ width: '60px', minWidth: '60px', display: 'flex', alignItems: 'center', justifyContent: 'flex-end', height: '24px' }}><span className="global-config-muted" style={{ fontSize: '12px' }}>TYCID:</span></Col>
            <Col flex="auto">
              <Form.Item name={['subsidiary', 'tianyancha', 'tycid']} style={{ marginBottom: 0, width: '100%' }}>
                <Input placeholder="可选，从 Cookie 中提取" size="small" />
              </Form.Item>
            </Col>
          </Row>

          {/* 爱企查配置 */}
          <Row gutter={12} align="middle" style={{ marginBottom: '12px' }}>
            <Col style={{ width: '180px', minWidth: '180px', display: 'flex', alignItems: 'center', height: '24px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '4px', width: '120px' }}>
                <Tooltip title="https://aiqicha.baidu.com">
                  <span className="global-config-label" style={{ fontWeight: 600, fontSize: '13px', cursor: 'help' }}>爱企查</span>
                </Tooltip>
                <Tooltip title="打开官网">
                  <LinkOutlined 
                    className="global-config-muted"
                    style={{ fontSize: '12px', cursor: 'pointer' }} 
                    onClick={() => window.open('https://aiqicha.baidu.com', '_blank')}
                  />
                </Tooltip>
              </div>
              <span className="global-config-muted" style={{ fontSize: '12px', marginLeft: 'auto' }}>Cookie:</span>
            </Col>
            <Col flex="auto">
              <Form.Item name={['subsidiary', 'aiqicha', 'cookie']} style={{ marginBottom: 0, width: '100%' }}>
                <Password placeholder="使用浏览器登录后复制 BAIDUID_AQC=xxx; BIDUPSID=xxx" size="small" />
              </Form.Item>
            </Col>
          </Row>

          {/* 风鸟配置 */}
          <Row gutter={12} align="middle" style={{ marginBottom: '12px' }}>
            <Col style={{ width: '180px', minWidth: '180px', display: 'flex', alignItems: 'center', height: '24px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '4px', width: '120px' }}>
                <Tooltip title="https://www.riskbird.com">
                  <span className="global-config-label" style={{ fontWeight: 600, fontSize: '13px', cursor: 'help' }}>风鸟 (Riskbird)</span>
                </Tooltip>
                <Tooltip title="打开官网">
                  <LinkOutlined 
                    className="global-config-muted"
                    style={{ fontSize: '12px', cursor: 'pointer' }} 
                    onClick={() => window.open('https://www.riskbird.com', '_blank')}
                  />
                </Tooltip>
              </div>
              <span className="global-config-muted" style={{ fontSize: '12px', marginLeft: 'auto' }}>Cookie:</span>
            </Col>
            <Col flex="auto">
              <Form.Item name={['subsidiary', 'riskbird', 'cookie']} style={{ marginBottom: 0, width: '100%' }}>
                <Password placeholder="粘贴浏览器中的 Cookie（含 app-uuid、first-authorization 等字段）" size="small" />
              </Form.Item>
            </Col>
          </Row>

          <Divider className="global-config-divider" style={{ margin: '12px 0' }} />

          <div className="global-config-hint-panel" style={{ fontSize: '11px', padding: '8px 12px', borderRadius: '4px' }}>
            <div style={{ marginBottom: '4px', fontWeight: 600 }}>💡 配置说明:</div>
            <div className="global-config-muted" style={{ fontSize: '10px', marginTop: '4px' }}>
              此配置与"工具 &gt; 子公司查询"页面的配置数据互通，在任意一处修改后，另一处会自动同步。
            </div>
          </div>
        </Card>

        {/* APP&小程序收集数据源配置 */}
        <Card
          title="APP&小程序收集数据源配置"
          size="small"
          className="tool-sidebar-card global-config-card"
          style={{ marginTop: 16 }}
        >
          {/* 七麦数据配置 */}
          <Row gutter={12} align="middle" style={{ marginBottom: '12px' }}>
            <Col style={{ width: '180px', minWidth: '180px', display: 'flex', alignItems: 'center', height: '24px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '4px', width: '120px' }}>
                <Tooltip title="https://www.qimai.cn">
                  <span className="global-config-label" style={{ fontWeight: 600, fontSize: '13px', cursor: 'help' }}>七麦数据</span>
                </Tooltip>
                <Tooltip title="打开官网">
                  <LinkOutlined 
                    className="global-config-muted"
                    style={{ fontSize: '12px', cursor: 'pointer' }} 
                    onClick={() => window.open('https://www.qimai.cn', '_blank')}
                  />
                </Tooltip>
              </div>
              <span className="global-config-muted" style={{ fontSize: '12px', marginLeft: 'auto' }}>Cookie:</span>
            </Col>
            <Col flex="auto">
              <Form.Item name={['app_collector', 'qimai', 'cookie']} style={{ marginBottom: 0, width: '100%' }}>
                <Password placeholder="登录七麦数据后复制浏览器Cookie (用于iOS/Android APP收集)" size="small" />
              </Form.Item>
            </Col>
          </Row>

          {/* 阿拉丁指数配置 */}
          <Row gutter={12} align="middle" style={{ marginBottom: '12px' }}>
            <Col style={{ width: '180px', minWidth: '180px', display: 'flex', alignItems: 'center', height: '24px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '4px', width: '120px' }}>
                <Tooltip title="https://www.aldzs.com">
                  <span className="global-config-label" style={{ fontWeight: 600, fontSize: '13px', cursor: 'help' }}>阿拉丁指数</span>
                </Tooltip>
                <Tooltip title="打开官网">
                  <LinkOutlined 
                    className="global-config-muted"
                    style={{ fontSize: '12px', cursor: 'pointer' }} 
                    onClick={() => window.open('https://www.aldzs.com', '_blank')}
                  />
                </Tooltip>
              </div>
              <span className="global-config-muted" style={{ fontSize: '12px', marginLeft: 'auto' }}>Cookie:</span>
            </Col>
            <Col flex="auto">
              <Form.Item name={['app_collector', 'aldzs', 'cookie']} style={{ marginBottom: 0, width: '100%' }}>
                <Password placeholder="登录阿拉丁指数后复制浏览器Cookie (用于微信小程序收集)" size="small" />
              </Form.Item>
            </Col>
          </Row>

          {/* 小蓝本配置 */}
          <Row gutter={12} align="middle" style={{ marginBottom: '12px' }}>
            <Col style={{ width: '180px', minWidth: '180px', display: 'flex', alignItems: 'center', height: '24px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '4px', width: '120px' }}>
                <Tooltip title="https://www.xiaolanben.com">
                  <span className="global-config-label" style={{ fontWeight: 600, fontSize: '13px', cursor: 'help' }}>小蓝本</span>
                </Tooltip>
                <Tooltip title="打开官网">
                  <LinkOutlined 
                    className="global-config-muted"
                    style={{ fontSize: '12px', cursor: 'pointer' }} 
                    onClick={() => window.open('https://www.xiaolanben.com', '_blank')}
                  />
                </Tooltip>
              </div>
              <span className="global-config-muted" style={{ fontSize: '12px', marginLeft: 'auto' }}>Cookie:</span>
            </Col>
            <Col flex="auto">
              <Form.Item name={['app_collector', 'xiaolanben', 'cookie']} style={{ marginBottom: 0, width: '100%' }}>
                <Password placeholder="登录小蓝本后复制浏览器Cookie (用于企业APP和小程序收集)" size="small" />
              </Form.Item>
            </Col>
          </Row>

          <Divider className="global-config-divider" style={{ margin: '12px 0' }} />

          <div className="global-config-hint-panel" style={{ fontSize: '11px', padding: '8px 12px', borderRadius: '4px' }}>
            <div style={{ marginBottom: '4px', fontWeight: 600 }}>💡 数据源说明:</div>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px', marginTop: '8px' }}>
              <span className="global-config-tag" style={{ padding: '2px 8px', borderRadius: '3px' }}>酷安市场 (免费)</span>
              <span className="global-config-tag" style={{ padding: '2px 8px', borderRadius: '3px' }}>七麦数据 (需Cookie)</span>
              <span className="global-config-tag" style={{ padding: '2px 8px', borderRadius: '3px' }}>阿拉丁指数 (需Cookie)</span>
              <span className="global-config-tag" style={{ padding: '2px 8px', borderRadius: '3px' }}>小蓝本 (需Cookie)</span>
            </div>
            <div className="global-config-muted" style={{ marginTop: '8px', fontSize: '10px' }}>
              酷安市场无需配置即可使用，可收集Android应用信息；小蓝本可同时收集APP和小程序
            </div>
          </div>
        </Card>
      </Form>
    </div>
  );
}
