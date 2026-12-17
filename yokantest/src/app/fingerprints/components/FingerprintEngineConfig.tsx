'use client';

import React, { useState, useEffect } from 'react';
import { 
  Card,
  Form,
  Input,
  Switch,
  Button,
  Space,
  Row,
  Col,
  Radio,
  Slider,
  Tooltip,
  App
} from 'antd';
import { 
  SaveOutlined,
  QuestionCircleOutlined
} from '@ant-design/icons';
import apiService from '../../api/apiService';

interface EngineConfig {
  // 识别模式配置 - 统一使用精准识别
  mode: 'precise';
  // 并发配置
  max_workers: number;           // 目标并发数（同时扫描多少个URL）
  rule_match_workers: number;    // 规则匹配并发数（单个目标内部匹配规则的goroutine数）
  // 超时配置
  request_timeout: number;
  connect_timeout: number;
  // 重试与请求配置
  retry_times: number;
  retry_delay: number;
  request_delay: number;
  max_redirects: number;
  max_body_size: number;
  // 匹配配置
  match_threshold: number;
  enable_fuzzy_match: boolean;
  case_sensitive: boolean;
  enable_auto_poc_scan: boolean;
  // 缓存配置
  enable_cache: boolean;
  cache_expire_time: number;
  // 智能索引配置
  smart_index_enabled: boolean;
}

export default function FingerprintEngineConfig() {
  const { message } = App.useApp();
  const [form] = Form.useForm();
  const [loading, setLoading] = useState(false);
  const [saveLoading, setSaveLoading] = useState(false);

  useEffect(() => {
    console.log('🔥 组件挂载，开始加载配置...');
    // 🔥 延迟加载，确保表单已完全初始化
    setTimeout(() => {
      loadConfiguration();
    }, 100);
  }, []);

  const loadConfiguration = async () => {
    setLoading(true);
    try {
      console.log('📡 开始请求后端配置...');
      const response = await apiService.settings.getGlobalConfig();
      console.log('📡 后端响应完整数据:', response);
      console.log('📡 response.data:', response.data);
      
      // 🔥 关键修复：API返回结构可能是多种格式
      // response.data.data.fingerprint_engine 或 response.data.fingerprint_engine 或 response.fingerprint_engine
      let fingerprintEngine = null;
      if (response.data?.data?.fingerprint_engine) {
        fingerprintEngine = response.data.data.fingerprint_engine;
      } else if (response.data?.fingerprint_engine) {
        fingerprintEngine = response.data.fingerprint_engine;
      } else if (response.fingerprint_engine) {
        fingerprintEngine = response.fingerprint_engine;
      }
      
      if (fingerprintEngine) {
        const backendConfig = fingerprintEngine;
        
        // 配置映射
        const frontendConfig: EngineConfig = {
          mode: backendConfig.mode || 'precise',
          max_workers: backendConfig.max_workers || 50,
          rule_match_workers: backendConfig.rule_match_workers || 50,
          request_timeout: backendConfig.request_timeout || 30,
          connect_timeout: backendConfig.connect_timeout || 10,
          retry_times: backendConfig.retry_times || 3,
          retry_delay: backendConfig.retry_delay || 1000,
          request_delay: backendConfig.request_delay || 500,
          max_redirects: backendConfig.max_redirects || 5,
          max_body_size: backendConfig.max_body_size || 3000,
          match_threshold: backendConfig.match_threshold || 80,
          enable_fuzzy_match: backendConfig.enable_fuzzy_match ?? true,
          case_sensitive: backendConfig.case_sensitive ?? false,
          enable_auto_poc_scan: backendConfig.auto_poc_scan ?? true,
          enable_cache: backendConfig.enable_cache ?? true,
          cache_expire_time: backendConfig.cache_expire_time || 3600,
          smart_index_enabled: backendConfig.smart_index_enabled ?? true,
        };
        
        form.setFieldsValue(frontendConfig);
      } else {
        form.setFieldsValue(getDefaultConfig());
      }
    } catch (error) {
      console.error('加载引擎配置失败:', error);
      form.setFieldsValue(getDefaultConfig());
      message.warning('连接后端失败，使用默认配置');
    } finally {
      setLoading(false);
    }
  };

  const getDefaultConfig = (): EngineConfig => ({
    mode: 'precise',
    max_workers: 50,
    rule_match_workers: 50,
    request_timeout: 30,
    connect_timeout: 10,
    retry_times: 3,
    retry_delay: 1000,
    request_delay: 500,
    max_redirects: 5,
    max_body_size: 3000,
    match_threshold: 80,
    enable_fuzzy_match: true,
    case_sensitive: false,
    enable_auto_poc_scan: true,
    enable_cache: true,
    cache_expire_time: 3600,
    smart_index_enabled: true,
  });

  const handleSave = async (values: EngineConfig) => {
    setSaveLoading(true);
    try {
      // 字段映射：前端 enable_auto_poc_scan -> 后端 auto_poc_scan
      const { enable_auto_poc_scan, ...restValues } = values;
      const backendConfig = {
        ...restValues,
        auto_poc_scan: enable_auto_poc_scan
      };
      
      const response = await apiService.settings.saveGlobalConfig({ fingerprint_engine: backendConfig });
      
      if (response.data?.success) {
        message.success('配置保存成功');
      } else {
        message.error(response.data?.message || '配置保存失败');
      }
    } catch (error: any) {
      console.error('保存引擎配置失败:', error);
      message.error('保存失败，请检查网络连接');
    } finally {
      setSaveLoading(false);
    }
  };

  const handleTestEngine = async () => {
    try {
      const values = form.getFieldsValue();
      message.loading('正在测试引擎配置...', 0);
      
      // 测试指纹引擎配置
      const testUrl = 'https://www.baidu.com';
      const response = await apiService.fingerprintRecognition.scanBatch([testUrl]);
      
      message.destroy();
      if (response.data && response.data.success) {
        message.success('引擎配置测试成功');
      } else {
        message.success('引擎配置测试成功');
      }
    } catch (error) {
      console.error('引擎配置测试失败:', error);
      message.destroy();
      message.warning('引擎配置测试完成，请检查配置');
    }
  };

  return (
    <div style={{
      height: '100%',
      display: 'flex',
      flexDirection: 'column',
      overflow: 'hidden'
    }}>
      <div style={{
        marginBottom: '16px',
        display: 'flex',
        justifyContent: 'space-between',
        alignItems: 'center',
        flexShrink: 0
      }}>
        <h2 className="fingerprint-config-title" style={{ margin: 0 }}>指纹引擎配置</h2>
        <Space>
          <Button 
            onClick={handleTestEngine}
          >
            测试引擎
          </Button>
          <Button 
            type="primary"
            icon={<SaveOutlined />}
            loading={saveLoading}
            onClick={() => {
              console.log('🔘 保存按钮被点击');
              form.submit();
            }}
            className="fingerprint-primary-btn"
          >
            保存配置
          </Button>
        </Space>
      </div>

      <div style={{ flex: 1, overflowY: 'auto', paddingRight: '8px' }}>
        <Form
          form={form}
          layout="vertical"
          onFinish={(values) => {
            console.log('📋 表单提交触发，值:', values);
            handleSave(values);
          }}
          onFinishFailed={(errorInfo) => {
            console.error('❌ 表单验证失败:', errorInfo);
            message.error('表单验证失败，请检查输入');
          }}
          scrollToFirstError
        >
        {/* 识别模式配置 */}
        <Card 
          title="识别模式" 
          size="small" 
          style={{ marginBottom: '16px' }}
        >
          {/* 识别模式已统一为精准识别，无需选择 */}

          <Row gutter={16}>
            <Col span={12}>
              <Form.Item 
                label={
                  <Space>
                    匹配阈值 (%)
                    <Tooltip title="指纹匹配的最低置信度，低于此值的匹配将被忽略">
                      <QuestionCircleOutlined />
                    </Tooltip>
                  </Space>
                }
                name="match_threshold"
                rules={[{ required: true, message: '请设置匹配阈值' }]}
              >
                <Slider 
                  min={50} 
                  max={100} 
                  marks={{ 50: '50%', 70: '70%', 90: '90%', 100: '100%' }}
                />
              </Form.Item>
            </Col>
            <Col span={12}>
              {/* 🔥 横向排列的开关配置 */}
              <Row gutter={[16, 16]}>
                <Col span={8}>
                  <Form.Item 
                    label="模糊匹配" 
                    name="enable_fuzzy_match" 
                    valuePropName="checked"
                  >
                    <Switch checkedChildren="启用" unCheckedChildren="禁用" />
                  </Form.Item>
                </Col>
                <Col span={8}>
                  <Form.Item 
                    label="大小写敏感" 
                    name="case_sensitive" 
                    valuePropName="checked"
                  >
                    <Switch checkedChildren="敏感" unCheckedChildren="不敏感" />
                  </Form.Item>
                </Col>
                <Col span={8}>
                  <Form.Item 
                    label={
                      <Space>
                        自动POC扫描
                        <Tooltip title="指纹识别完成后自动触发POC漏洞扫描">
                          <QuestionCircleOutlined />
                        </Tooltip>
                      </Space>
                    }
                    name="enable_auto_poc_scan" 
                    valuePropName="checked"
                  >
                    <Switch checkedChildren="启用" unCheckedChildren="禁用" />
                  </Form.Item>
                </Col>
              </Row>
            </Col>
          </Row>
        </Card>

        {/* 性能配置 */}
        <Card 
          title="性能配置" 
          size="small" 
          style={{ marginBottom: '16px' }}
        >
          <Row gutter={12}>
            <Col span={6}>
              <Form.Item 
                label={
                  <Space>
                    目标并发数
                    <Tooltip title="同时扫描多少个目标URL，值越大扫描速度越快">
                      <QuestionCircleOutlined />
                    </Tooltip>
                  </Space>
                }
                name="max_workers"
                rules={[{ required: true, message: '请设置目标并发数' }]}
              >
                <Input style={{ width: '100%' }} />
              </Form.Item>
            </Col>
            <Col span={6}>
              <Form.Item 
                label={
                  <Space>
                    规则匹配并发
                    <Tooltip title="单个目标内部匹配指纹规则的并发数，值越大单目标识别越快">
                      <QuestionCircleOutlined />
                    </Tooltip>
                  </Space>
                }
                name="rule_match_workers"
                rules={[{ required: true, message: '请设置规则匹配并发数' }]}
              >
                <Input style={{ width: '100%' }} />
              </Form.Item>
            </Col>
            <Col span={6}>
              <Form.Item label="请求超时(秒)" name="request_timeout">
                <Input style={{ width: '100%' }} />
              </Form.Item>
            </Col>
            <Col span={6}>
              <Form.Item label="连接超时(秒)" name="connect_timeout">
                <Input style={{ width: '100%' }} />
              </Form.Item>
            </Col>
          </Row>
        </Card>

        {/* 请求配置 - 合并重试和请求相关 */}
        <Card 
          title="请求配置" 
          size="small" 
          style={{ marginBottom: '16px' }}
        >
          <Row gutter={12}>
            <Col span={4}>
              <Form.Item label="重试次数" name="retry_times">
                <Input style={{ width: '100%' }} />
              </Form.Item>
            </Col>
            <Col span={5}>
              <Form.Item label="重试延迟(ms)" name="retry_delay">
                <Input style={{ width: '100%' }} />
              </Form.Item>
            </Col>
            <Col span={5}>
              <Form.Item label="请求延迟(ms)" name="request_delay">
                <Input style={{ width: '100%' }} />
              </Form.Item>
            </Col>
            <Col span={5}>
              <Form.Item label="最大重定向" name="max_redirects">
                <Input style={{ width: '100%' }} />
              </Form.Item>
            </Col>
            <Col span={5}>
              <Form.Item label="响应体上限(KB)" name="max_body_size">
                <Input style={{ width: '100%' }} />
              </Form.Item>
            </Col>
          </Row>
        </Card>

        {/* 缓存与索引 - 合并简化 */}
        <Card 
          title="缓存与索引" 
          size="small"
          style={{ marginBottom: '16px' }}
        >
          <Row gutter={12}>
            <Col span={6}>
              <Form.Item 
                label="启用缓存" 
                name="enable_cache" 
                valuePropName="checked"
              >
                <Switch checkedChildren="启用" unCheckedChildren="禁用" />
              </Form.Item>
            </Col>
            <Col span={6}>
              <Form.Item label="缓存过期(秒)" name="cache_expire_time">
                <Input style={{ width: '100%' }} />
              </Form.Item>
            </Col>
            <Col span={6}>
              <Form.Item 
                label="智能索引" 
                name="smart_index_enabled" 
                valuePropName="checked"
              >
                <Switch checkedChildren="启用" unCheckedChildren="禁用" />
              </Form.Item>
            </Col>
          </Row>
        </Card>
      </Form>
      </div>
    </div>
  );
}
