import React, { useState } from 'react';
import { App, Form, Input, Select, Button, Card, Space, Tag, Typography } from 'antd';
import { CloudDownloadOutlined, CodeOutlined, AppstoreAddOutlined } from '@ant-design/icons';
import apiService from '@/app/api/apiService';

const { Option } = Select;
const { TextArea } = Input;
const { Text, Title } = Typography;

interface ExternalToolImportFormProps {
  onSuccess: () => void;
}

const ExternalToolImportForm: React.FC<ExternalToolImportFormProps> = ({ onSuccess }) => {
  const { message } = App.useApp();
  const [form] = Form.useForm();
  const [loading, setLoading] = useState(false);
  const [commandPreview, setCommandPreview] = useState<string>('');
  const [configMode, setConfigMode] = useState<'advanced' | 'simple'>('simple'); // 配置模式

  // 预设的工具模板
  const toolTemplates = {
    nmap: {
      name: 'Nmap端口扫描',
      module: 'port_scan',
      execution_type: 'external',
      path: 'nmap',
      description: '使用Nmap进行高性能端口扫描',
      // 简单模式配置
      simple_command: 'nmap -T4 {target} -p {ports} --open',
      // 高级模式配置
      parameters: JSON.stringify({
        param_mapping: {
          target: '-T4 {value}',
          ports: '-p {value}'
        },
        default_args: ['-T4', '--open'],
        output_parser: {
          type: 'line'
        }
      }, null, 2)
    },
    subfinder: {
      name: 'Subfinder子域名发现',
      module: 'subdomain', 
      execution_type: 'external',
      path: 'subfinder',
      description: '使用Subfinder进行快速子域名发现',
      simple_command: 'subfinder -d {domain} -silent -oJ',
      parameters: JSON.stringify({
        param_mapping: {
          domain: '-d {value}',
          silent: '-silent'
        },
        default_args: ['-silent', '-oJ'],
        output_parser: {
          type: 'json'
        }
      }, null, 2)
    },
    httpx: {
      name: 'HttpX存活检测',
      module: 'url_alive',
      execution_type: 'external', 
      path: 'httpx',
      description: '使用HttpX进行URL存活检测',
      simple_command: 'httpx {url} -timeout {timeout} -silent -json',
      parameters: JSON.stringify({
        param_mapping: {
          url: '{value}',
          timeout: '-timeout {value}'
        },
        default_args: ['-silent', '-json'],
        output_parser: {
          type: 'line'
        }
      }, null, 2)
    },
    nuclei: {
      name: 'Nuclei漏洞扫描',
      module: 'vulnerability',
      execution_type: 'wrapper',
      path: 'nuclei', 
      description: '使用Nuclei进行智能漏洞扫描（包装器增强）',
      simple_command: 'nuclei -u {target} -severity {severity} -silent -jsonl',
      parameters: JSON.stringify({
        param_mapping: {
          target: '-u {value}',
          severity: '-severity {value}'
        },
        default_args: ['-silent', '-jsonl'],
        output_parser: {
          type: 'line'
        }
      }, null, 2)
    }
  };

  const handleTemplateSelect = (templateKey: string) => {
    const template = toolTemplates[templateKey as keyof typeof toolTemplates];
    if (template) {
      if (configMode === 'simple') {
        // 简单模式：使用直接命令
        const simpleData = {
          name: template.name,
          module: template.module,
          execution_type: template.execution_type,
          path: template.path,
          description: template.description,
          command: template.simple_command
        };
        form.setFieldsValue(simpleData);
        setCommandPreview(template.simple_command || '');
      } else {
        // 高级模式：使用JSON配置
        const advancedData = {
          name: template.name,
          module: template.module,
          execution_type: template.execution_type,
          path: template.path,
          description: template.description,
          parameters: template.parameters
        };
        form.setFieldsValue(advancedData);
        updateCommandPreview(template.path, template.parameters);
      }
    }
  };

  // 生成命令预览
  const generateCommandPreview = (toolPath: string, parametersJson: string, sampleParams: any = {}) => {
    try {
      if (!parametersJson || !toolPath) {
        return '';
      }

      const config = JSON.parse(parametersJson);
      const { param_mapping = {}, default_args = [] } = config;

      // 使用示例参数或默认参数
      const exampleParams = sampleParams || {
        url: 'http://example.com',
        target: '192.168.1.1',
        domain: 'example.com',
        ports: '80,443,8080',
        timeout: '10',
        threads: '100'
      };

      // 构建命令
      let command = toolPath;
      
      // 添加映射的参数
      Object.entries(param_mapping).forEach(([key, format]) => {
        if (exampleParams[key]) {
          const formattedArg = (format as string).replace('{value}', exampleParams[key]);
          
          // 处理不同的参数格式
          if (formattedArg.includes('=')) {
            // 格式: --target=value
            command += ' ' + formattedArg;
          } else if (formattedArg.includes(' ')) {
            // 格式: -T4 value 或 --timeout 10
            const parts = formattedArg.split(' ');
            command += ' ' + parts.join(' ');
          } else if (formattedArg === exampleParams[key]) {
            // 格式: {value} (直接值)
            command += ' ' + formattedArg;
          } else {
            // 格式: -p80,443 或 -silent
            command += ' ' + formattedArg;
          }
        }
      });

      // 添加默认参数
      if (default_args.length > 0) {
        command += ' ' + default_args.join(' ');
      }

      return command;
    } catch (error) {
      return '⚠️ JSON格式错误，无法生成预览';
    }
  };

  // 根据工具模块获取示例参数
  const getExampleParamsByModule = (module: string) => {
    const examples = {
      port_scan: {
        target: '192.168.1.1',
        ports: '80,443,8080',
        threads: '100',
        timeout: '10'
      },
      subdomain: {
        domain: 'example.com',
        threads: '50',
        timeout: '10'
      },
      url_alive: {
        url: 'http://example.com',
        timeout: '10',
        threads: '100'
      },
      vulnerability: {
        target: 'http://example.com',
        severity: 'high',
        template: 'cves/',
        output: '/tmp/results.json'
      },
      fingerprint: {
        target: 'http://example.com',
        timeout: '10'
      }
    };
    return examples[module as keyof typeof examples] || examples.port_scan;
  };

  // 更新命令预览
  const updateCommandPreview = (toolPath?: string, parametersJson?: string) => {
    const path = toolPath || form.getFieldValue('path') || '';
    const params = parametersJson || form.getFieldValue('parameters') || '';
    const module = form.getFieldValue('module') || 'port_scan';
    const exampleParams = getExampleParamsByModule(module);
    const preview = generateCommandPreview(path, params, exampleParams);
    setCommandPreview(preview);
  };

  // 监听表单变化
  const handleFormChange = () => {
    if (configMode === 'simple') {
      // 简单模式：直接显示命令
      const command = form.getFieldValue('command') || '';
      setCommandPreview(command);
    } else {
      // 高级模式：生成命令预览
      updateCommandPreview();
    }
  };

  const handleSubmit = async (values: any) => {
    setLoading(true);
    try {
      console.log('提交外部工具配置:', values);
      
      let toolConfig: any = {
        name: values.name,
        module: values.module,
        execution_type: values.execution_type,
        path: values.path,
        description: values.description
      };

      if (configMode === 'simple') {
        // 简单模式：使用直接命令
        toolConfig.command = values.command;
        toolConfig.config = {
          type: 'simple_command',
          command_template: values.command,
          output_parser: { type: 'line' }
        };
      } else {
        // 高级模式：验证和解析JSON参数
        let parsedParameters;
        try {
          parsedParameters = JSON.parse(values.parameters);
        } catch (error) {
          message.error('参数配置格式错误，请检查JSON格式');
          setLoading(false);
          return;
        }
        toolConfig.config = parsedParameters;
      }

      // 调用API创建工具
      await apiService.tools.importExternal(toolConfig);
      
      message.success('外部工具导入成功！');
      form.resetFields();
      onSuccess();
    } catch (error) {
      console.error('导入外部工具失败:', error);
      message.error('导入失败: ' + (error as any).message);
    } finally {
      setLoading(false);
    }
  };

  const getExecutionTypeTag = (type: string) => {
    switch (type) {
      case 'external':
        return <Tag icon={<CloudDownloadOutlined />} color="green">外部工具</Tag>;
      case 'wrapper':
        return <Tag icon={<AppstoreAddOutlined />} color="orange">包装器工具</Tag>;
      default:
        return <Tag color="default">{type}</Tag>;
    }
  };

  return (
    <div>
      {/* 配置模式选择 */}
      <Card size="small" style={{ marginBottom: '16px' }}>
        <Title level={5} style={{ margin: 0, marginBottom: '12px' }}>
          ⚙️ 配置模式：
        </Title>
        <Space style={{ marginBottom: '12px' }}>
          <Button 
            type={configMode === 'simple' ? 'primary' : 'default'}
            size="small"
            onClick={() => setConfigMode('simple')}
          >
            🚀 简单模式 - 直接命令
          </Button>
          <Button 
            type={configMode === 'advanced' ? 'primary' : 'default'}
            size="small"
            onClick={() => setConfigMode('advanced')}
          >
            🔧 高级模式 - JSON配置
          </Button>
        </Space>
        
        <div style={{ 
          padding: '8px 12px', 
          backgroundColor: configMode === 'simple' ? '#e6f7ff' : '#fff7e6',
          border: `1px solid ${configMode === 'simple' ? '#91d5ff' : '#ffd591'}`,
          borderRadius: '6px',
          fontSize: '12px'
        }}>
          {configMode === 'simple' ? (
            <Text type="secondary">
              💡 <strong>简单模式：</strong> 直接输入完整命令，支持参数占位符 {'{target}'}, {'{domain}'}, {'{url}'} 等
            </Text>
          ) : (
            <Text type="secondary">
              💡 <strong>高级模式：</strong> 使用JSON配置参数映射、默认参数和输出解析规则
            </Text>
          )}
        </div>
      </Card>

      {/* 快速模板选择 */}
      <Card size="small" style={{ marginBottom: '16px' }}>
        <Title level={5} style={{ margin: 0, marginBottom: '12px' }}>
          🚀 快速开始 - 选择工具模板：
        </Title>
        <Space wrap>
          {Object.entries(toolTemplates).map(([key, template]) => (
            <Button 
              key={key}
              size="small"
              onClick={() => handleTemplateSelect(key)}
              style={{ marginBottom: '8px' }}
            >
              {template.name} {getExecutionTypeTag(template.execution_type)}
            </Button>
          ))}
        </Space>
      </Card>

      <Form
        form={form}
        layout="vertical"
        onFinish={handleSubmit}
        onValuesChange={handleFormChange}
        initialValues={{
          execution_type: 'external',
          module: 'port_scan'
        }}
      >
        <Form.Item
          name="name"
          label="工具名称"
          rules={[{ required: true, message: '请输入工具名称' }]}
        >
          <Input placeholder="例如: Nmap端口扫描" />
        </Form.Item>

        <Form.Item
          name="module" 
          label="工具模块"
          rules={[{ required: true, message: '请选择工具模块' }]}
        >
          <Select placeholder="选择工具模块">
            <Option value="port_scan">端口扫描</Option>
            <Option value="subdomain">子域名发现</Option>
            <Option value="url_alive">URL测活</Option>
            <Option value="vulnerability">漏洞扫描</Option>
            <Option value="fingerprint">指纹识别</Option>
            <Option value="custom">自定义</Option>
          </Select>
        </Form.Item>

        <Form.Item
          name="execution_type"
          label="执行类型" 
          rules={[{ required: true, message: '请选择执行类型' }]}
        >
          <Select placeholder="选择执行类型">
            <Option value="external">
              <Space>
                <CloudDownloadOutlined style={{ color: '#52c41a' }} />
                <span>外部工具 - 直接系统调用，快速集成</span>
              </Space>
            </Option>
            <Option value="wrapper">
              <Space>
                <AppstoreAddOutlined style={{ color: '#fa8c16' }} />
                <span>包装器工具 - Go包装 + 外部调用，智能处理</span>
              </Space>
            </Option>
          </Select>
        </Form.Item>

        <Form.Item
          name="path"
          label="工具路径"
          rules={[{ required: true, message: '请输入工具路径' }]}
          extra="相对于external_tools目录的路径，例如: nmap/nmap"
        >
          <Input placeholder="例如: nmap/nmap 或 subfinder/subfinder" />
        </Form.Item>

        <Form.Item
          name="description"
          label="工具描述"
        >
          <TextArea rows={2} placeholder="描述工具的功能和用途" />
        </Form.Item>

        {/* 根据配置模式显示不同的配置字段 */}
        {configMode === 'simple' ? (
          <Form.Item
            name="command"
            label="工具命令"
            rules={[{ required: true, message: '请输入工具命令' }]}
            extra="支持参数占位符：{target}, {domain}, {url}, {ports}, {timeout} 等"
          >
            <TextArea
              rows={3}
              placeholder="例如: nmap -T4 {target} -p {ports} --open"
              style={{ fontFamily: 'Monaco, Consolas, monospace', fontSize: '13px' }}
            />
          </Form.Item>
        ) : (
          <Form.Item
            name="parameters"
            label="参数配置 (JSON格式)"
            rules={[{ required: true, message: '请输入参数配置' }]}
            extra="配置参数映射、默认参数和输出解析规则"
          >
            <TextArea
              rows={8}
              placeholder={`{
  "param_mapping": {
    "target": "-T4 {value}",
    "ports": "-p {value}"
  },
  "default_args": ["-T4", "--open"],
  "output_parser": {
    "type": "line"
  }
}`}
              style={{ fontFamily: 'Monaco, Consolas, monospace', fontSize: '12px' }}
            />
          </Form.Item>
        )}

        {/* 命令预览框 */}
        <Form.Item
          label={
            <Space>
              <span>🔍 命令预览</span>
              <Tag color="blue">实时生成</Tag>
            </Space>
          }
          extra={configMode === 'simple' ? 
            "直接显示输入的命令（参数占位符将在运行时替换）" : 
            "基于上述配置自动生成的实际命令行，使用示例参数"
          }
        >
          <Card 
            size="small" 
            style={{ 
              backgroundColor: '#f6f8fa',
              border: '1px solid #d1d9e0',
              borderRadius: '6px'
            }}
          >
            <div style={{ 
              fontFamily: 'Monaco, Consolas, "Courier New", monospace',
              fontSize: '13px',
              color: '#24292f',
              padding: '8px',
              minHeight: '40px',
              wordBreak: 'break-all',
              lineHeight: '1.6'
            }}>
              {commandPreview || (
                <span style={{ color: '#8b949e', fontStyle: 'italic' }}>
                  💡 请填写工具路径和参数配置以查看命令预览
                </span>
              )}
            </div>
          </Card>

          {/* 示例参数说明 */}
          {commandPreview && (
            <div style={{ 
              marginTop: '8px', 
              padding: '8px 12px',
              backgroundColor: '#fff3cd',
              border: '1px solid #ffeaa7',
              borderRadius: '4px',
              fontSize: '12px'
            }}>
              <Text type="secondary">
                💡 <strong>示例参数：</strong> 
                {(() => {
                  const module = form.getFieldValue('module') || 'port_scan';
                  const exampleParams = getExampleParamsByModule(module);
                  return Object.entries(exampleParams)
                    .map(([key, value]) => `${key}=${value}`)
                    .join(', ');
                })()}
              </Text>
            </div>
          )}
        </Form.Item>

        <Form.Item>
          <Space>
            <Button type="primary" htmlType="submit" loading={loading}>
              导入工具
            </Button>
            <Button onClick={() => form.resetFields()}>
              重置
            </Button>
          </Space>
        </Form.Item>
      </Form>
    </div>
  );
};

export default ExternalToolImportForm; 
 
 
 
 
 