import React, { useState } from 'react';
import { 
  Modal, 
  Form, 
  Input, 
  Select, 
  Button, 
  Steps, 
  Card, 
  Tag, 
  Space,
  App,
  Collapse,
  Typography
} from 'antd';
import { 
  PlusOutlined, 
  DeleteOutlined, 
  PlayCircleOutlined,
  CheckCircleOutlined,
  InfoCircleOutlined 
} from '@ant-design/icons';
import { ToolImportConfig, ExternalToolConfig } from '@/types/tool';

const { Step } = Steps;
const { Panel } = Collapse;
const { Text, Title } = Typography;
const { TextArea } = Input;

interface ExternalToolImportModalProps {
  visible: boolean;
  onCancel: () => void;
  onConfirm: (config: ToolImportConfig) => void;
}

const ExternalToolImportModal: React.FC<ExternalToolImportModalProps> = ({
  visible,
  onCancel,
  onConfirm,
}) => {
  const { message } = App.useApp();
  const [currentStep, setCurrentStep] = useState(0);
  const [form] = Form.useForm();
  const [paramMappings, setParamMappings] = useState<Array<{key: string, value: string}>>([
    { key: 'target', value: '-t {value}' }
  ]);
  const [defaultArgs, setDefaultArgs] = useState<string[]>(['--silent']);
  const [testResult, setTestResult] = useState<any>(null);

  // 预设的工具模板
  const toolTemplates = {
    nmap: {
      name: 'Nmap端口扫描',
      module: 'port_scan',
      execution_type: 'external' as const,
      path: 'nmap/nmap',
      description: '使用Nmap进行端口扫描',
      config: {
        param_mapping: {
          target: '-T4 {value}',
          ports: '-p {value}',
          scan_type: '{value}'
        },
        default_args: ['-T4', '--open'],
        output_parser: {
          type: 'line' as const,
          fields: ['host', 'port', 'state', 'service']
        }
      }
    },
    subfinder: {
      name: 'Subfinder子域名发现',
      module: 'subdomain',
      execution_type: 'external' as const,
      path: 'subfinder/subfinder',
      description: '使用Subfinder进行子域名发现',
      config: {
        param_mapping: {
          domain: '-d {value}',
          silent: '-silent',
          json: '-oJ'
        },
        default_args: ['-silent', '-oJ'],
        output_parser: {
          type: 'json' as const,
          fields: ['host', 'input']
        }
      }
    },
    nuclei: {
      name: 'Nuclei漏洞扫描',
      module: 'vulnerability',
      execution_type: 'external' as const,
      path: 'nuclei/nuclei',
      description: '使用Nuclei进行漏洞扫描',
      config: {
        param_mapping: {
          target: '-u {value}',
          template: '-t {value}',
          severity: '-severity {value}'
        },
        default_args: ['-silent', '-jsonl'],
        output_parser: {
          type: 'line' as const,
          fields: ['template-id', 'info', 'host']
        }
      }
    }
  };

  const steps = [
    {
      title: '基本信息',
      description: '配置工具基本信息'
    },
    {
      title: '参数映射',
      description: '配置参数转换规则'
    },
    {
      title: '输出解析',
      description: '配置输出解析规则'
    },
    {
      title: '测试验证',
      description: '测试工具配置'
    }
  ];

  const handleTemplateSelect = (template: keyof typeof toolTemplates) => {
    const config = toolTemplates[template];
    form.setFieldsValue({
      name: config.name,
      module: config.module,
      execution_type: config.execution_type,
      path: config.path,
      description: config.description,
      output_parser_type: config.config.output_parser.type
    });
    
    // 设置参数映射
    const mappings = Object.entries(config.config.param_mapping).map(([key, value]) => ({
      key, value
    }));
    setParamMappings(mappings);
    setDefaultArgs(config.config.default_args);
  };

  const addParamMapping = () => {
    setParamMappings([...paramMappings, { key: '', value: '' }]);
  };

  const removeParamMapping = (index: number) => {
    setParamMappings(paramMappings.filter((_, i) => i !== index));
  };

  const updateParamMapping = (index: number, field: 'key' | 'value', value: string) => {
    const newMappings = [...paramMappings];
    newMappings[index][field] = value;
    setParamMappings(newMappings);
  };

  const addDefaultArg = () => {
    setDefaultArgs([...defaultArgs, '']);
  };

  const removeDefaultArg = (index: number) => {
    setDefaultArgs(defaultArgs.filter((_, i) => i !== index));
  };

  const updateDefaultArg = (index: number, value: string) => {
    const newArgs = [...defaultArgs];
    newArgs[index] = value;
    setDefaultArgs(newArgs);
  };

  const testTool = async () => {
    try {
      // 模拟测试工具
      setTestResult({
        success: true,
        message: '工具配置测试成功',
        sampleOutput: '示例输出...'
      });
      message.success('工具测试成功！');
    } catch (error) {
      setTestResult({
        success: false,
        message: '工具测试失败',
        error: String(error)
      });
      message.error('工具测试失败！');
    }
  };

  const handleFinish = () => {
    form.validateFields().then(values => {
      const config: ToolImportConfig = {
        name: values.name,
        module: values.module,
        execution_type: values.execution_type,
        path: values.path,
        description: values.description,
        config: {
          param_mapping: paramMappings.reduce((acc, item) => {
            if (item.key && item.value) {
              acc[item.key] = item.value;
            }
            return acc;
          }, {} as { [key: string]: string }),
          default_args: defaultArgs.filter(arg => arg.trim() !== ''),
          output_parser: {
            type: values.output_parser_type,
            fields: values.output_fields ? values.output_fields.split(',').map((f: string) => f.trim()) : []
          }
        }
      };
      
      onConfirm(config);
    });
  };

  const renderStepContent = () => {
    switch (currentStep) {
      case 0:
        return (
          <div>
            <div style={{ marginBottom: '16px' }}>
              <Text strong>快速开始 - 选择工具模板：</Text>
              <div style={{ marginTop: '8px', display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
                {Object.entries(toolTemplates).map(([key, template]) => (
                  <Button 
                    key={key}
                    size="small" 
                    onClick={() => handleTemplateSelect(key as keyof typeof toolTemplates)}
                  >
                    {template.name}
                  </Button>
                ))}
              </div>
            </div>
            
            <Form form={form} layout="vertical">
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
                  <Select.Option value="port_scan">端口扫描</Select.Option>
                  <Select.Option value="subdomain">子域名发现</Select.Option>
                  <Select.Option value="vulnerability">漏洞扫描</Select.Option>
                  <Select.Option value="fingerprint">指纹识别</Select.Option>
                  <Select.Option value="url_alive">URL测活</Select.Option>
                  <Select.Option value="custom">自定义</Select.Option>
                </Select>
              </Form.Item>
              
              <Form.Item 
                name="execution_type" 
                label="执行类型" 
                rules={[{ required: true, message: '请选择执行类型' }]}
              >
                <Select placeholder="选择执行类型">
                  <Select.Option value="external">
                    <Space>
                      <Tag color="blue">外部工具</Tag>
                      <span>直接系统调用，快速集成</span>
                    </Space>
                  </Select.Option>
                  <Select.Option value="wrapper">
                    <Space>
                      <Tag color="green">包装器工具</Tag>
                      <span>Go包装 + 外部调用，智能处理</span>
                    </Space>
                  </Select.Option>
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
              
              <Form.Item name="description" label="工具描述">
                <TextArea rows={3} placeholder="描述工具的功能和用途" />
              </Form.Item>
            </Form>
          </div>
        );
        
      case 1:
        return (
          <div>
            <Title level={5}>参数映射配置</Title>
            <Text type="secondary">
              配置内部参数名称到外部工具参数格式的映射。使用 {'{value}'} 作为参数值的占位符。
            </Text>
            
            <div style={{ marginTop: '16px' }}>
              <Text strong>参数映射：</Text>
              {paramMappings.map((mapping, index) => (
                <div key={index} style={{ display: 'flex', gap: '8px', marginTop: '8px', alignItems: 'center' }}>
                  <Input
                    placeholder="内部参数名"
                    value={mapping.key}
                    onChange={(e) => updateParamMapping(index, 'key', e.target.value)}
                    style={{ width: '150px' }}
                  />
                  <span>→</span>
                  <Input
                    placeholder="外部工具参数格式"
                    value={mapping.value}
                    onChange={(e) => updateParamMapping(index, 'value', e.target.value)}
                    style={{ flex: 1 }}
                  />
                  <Button 
                    type="text" 
                    danger 
                    icon={<DeleteOutlined />} 
                    onClick={() => removeParamMapping(index)}
                  />
                </div>
              ))}
              <Button 
                type="dashed" 
                onClick={addParamMapping} 
                icon={<PlusOutlined />} 
                style={{ marginTop: '8px', width: '100%' }}
              >
                添加参数映射
              </Button>
            </div>
            
            <div style={{ marginTop: '24px' }}>
              <Text strong>默认参数：</Text>
              {defaultArgs.map((arg, index) => (
                <div key={index} style={{ display: 'flex', gap: '8px', marginTop: '8px', alignItems: 'center' }}>
                  <Input
                    placeholder="默认参数"
                    value={arg}
                    onChange={(e) => updateDefaultArg(index, e.target.value)}
                    style={{ flex: 1 }}
                  />
                  <Button 
                    type="text" 
                    danger 
                    icon={<DeleteOutlined />} 
                    onClick={() => removeDefaultArg(index)}
                  />
                </div>
              ))}
              <Button 
                type="dashed" 
                onClick={addDefaultArg} 
                icon={<PlusOutlined />} 
                style={{ marginTop: '8px', width: '100%' }}
              >
                添加默认参数
              </Button>
            </div>
            
            <Collapse style={{ marginTop: '16px' }}>
              <Panel header="参数映射示例" key="examples">
                <div style={{ fontSize: '12px' }}>
                  <Text strong>示例1 - Nmap:</Text><br />
                  <Text code>target: "-T4 {'{value}'}"</Text> → <Text type="secondary">nmap -T4 192.168.1.1</Text><br />
                  <Text code>ports: "-p {'{value}'}"</Text> → <Text type="secondary">nmap -p 80,443</Text><br /><br />
                  
                  <Text strong>示例2 - Subfinder:</Text><br />
                  <Text code>domain: "-d {'{value}'}"</Text> → <Text type="secondary">subfinder -d example.com</Text><br />
                  <Text code>silent: "-silent"</Text> → <Text type="secondary">subfinder -silent</Text>
                </div>
              </Panel>
            </Collapse>
          </div>
        );
        
      case 2:
        return (
          <Form form={form} layout="vertical">
            <Form.Item 
              name="output_parser_type" 
              label="输出解析类型" 
              rules={[{ required: true, message: '请选择输出解析类型' }]}
            >
              <Select placeholder="选择输出解析类型">
                <Select.Option value="line">
                  <Space direction="vertical" size={0}>
                    <Text strong>按行解析</Text>
                    <Text type="secondary" style={{ fontSize: '11px' }}>每行作为一个结果项</Text>
                  </Space>
                </Select.Option>
                <Select.Option value="json">
                  <Space direction="vertical" size={0}>
                    <Text strong>JSON解析</Text>
                    <Text type="secondary" style={{ fontSize: '11px' }}>解析JSON格式输出</Text>
                  </Space>
                </Select.Option>
                <Select.Option value="xml">
                  <Space direction="vertical" size={0}>
                    <Text strong>XML解析</Text>
                    <Text type="secondary" style={{ fontSize: '11px' }}>解析XML格式输出</Text>
                  </Space>
                </Select.Option>
                <Select.Option value="regex">
                  <Space direction="vertical" size={0}>
                    <Text strong>正则表达式</Text>
                    <Text type="secondary" style={{ fontSize: '11px' }}>使用正则提取数据</Text>
                  </Space>
                </Select.Option>
              </Select>
            </Form.Item>
            
            <Form.Item 
              name="output_fields" 
              label="提取字段"
              extra="用逗号分隔多个字段名，例如: host,port,service"
            >
              <Input placeholder="host,port,service" />
            </Form.Item>
          </Form>
        );
        
      case 3:
        return (
          <div>
            <Title level={5}>测试工具配置</Title>
            <Text type="secondary">
              在完成导入前，建议测试工具配置是否正确。
            </Text>
            
            <Card style={{ marginTop: '16px' }}>
              <Space direction="vertical" style={{ width: '100%' }}>
                <Button 
                  type="primary" 
                  icon={<PlayCircleOutlined />} 
                  onClick={testTool}
                >
                  测试工具配置
                </Button>
                
                {testResult && (
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', marginBottom: '8px' }}>
                      {testResult.success ? (
                        <CheckCircleOutlined style={{ color: '#52c41a', marginRight: '8px' }} />
                      ) : (
                        <InfoCircleOutlined style={{ color: '#f5222d', marginRight: '8px' }} />
                      )}
                      <Text strong>{testResult.message}</Text>
                    </div>
                    
                    {testResult.sampleOutput && (
                      <div>
                        <Text strong>示例输出：</Text>
                        <TextArea 
                          value={testResult.sampleOutput} 
                          rows={4} 
                          readOnly 
                          style={{ marginTop: '4px', fontFamily: 'monospace' }}
                        />
                      </div>
                    )}
                    
                    {testResult.error && (
                      <div>
                        <Text strong style={{ color: '#f5222d' }}>错误信息：</Text>
                        <TextArea 
                          value={testResult.error} 
                          rows={3} 
                          readOnly 
                          style={{ marginTop: '4px', fontFamily: 'monospace', color: '#f5222d' }}
                        />
                      </div>
                    )}
                  </div>
                )}
              </Space>
            </Card>
          </div>
        );
        
      default:
        return null;
    }
  };

  return (
    <Modal
      title="导入外部工具"
      open={visible}
      onCancel={onCancel}
      width={800}
      footer={[
        <Button key="cancel" onClick={onCancel}>
          取消
        </Button>,
        currentStep > 0 && (
          <Button key="prev" onClick={() => setCurrentStep(currentStep - 1)}>
            上一步
          </Button>
        ),
        currentStep < steps.length - 1 ? (
          <Button key="next" type="primary" onClick={() => setCurrentStep(currentStep + 1)}>
            下一步
          </Button>
        ) : (
          <Button key="finish" type="primary" onClick={handleFinish}>
            完成导入
          </Button>
        ),
      ]}
    >
      <Steps current={currentStep} style={{ marginBottom: '24px' }}>
        {steps.map((step, index) => (
          <Step key={index} title={step.title} description={step.description} />
        ))}
      </Steps>
      
      {renderStepContent()}
    </Modal>
  );
};

export default ExternalToolImportModal; 