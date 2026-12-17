'use client';

import React, { useState } from 'react';
import { Modal, Select, Form, Space, Button, Typography, Alert, Tag } from 'antd';
import { MergeOutlined } from '@ant-design/icons';

const { Text } = Typography;
const { Option } = Select;

interface Module {
  id: string;
  name: string;
  type: string;
  nodeType: string;
  toolCount: number;
  color: string;
  icon: string;
}

interface ModuleMergeModalProps {
  visible: boolean;
  sourceModule: Module | null;
  targetModules: Module[];
  onMerge: (sourceId: string, targetId: string) => void;
  onCancel: () => void;
}

export default function ModuleMergeModal({
  visible,
  sourceModule,
  targetModules,
  onMerge,
  onCancel
}: ModuleMergeModalProps) {
  const [form] = Form.useForm();
  const [selectedTarget, setSelectedTarget] = useState<string | null>(null);

  const handleMerge = async () => {
    if (!sourceModule || !selectedTarget) return;
    
    try {
      await form.validateFields();
      onMerge(sourceModule.id, selectedTarget);
      form.resetFields();
      setSelectedTarget(null);
    } catch (error) {
      console.error('表单验证失败:', error);
    }
  };

  const handleCancel = () => {
    form.resetFields();
    setSelectedTarget(null);
    onCancel();
  };

  const compatibleTargets = targetModules.filter(target => 
    target.id !== sourceModule?.id &&
    (target.nodeType === 'aggregator' || sourceModule?.nodeType === 'aggregator')
  );

  const selectedTargetModule = targetModules.find(m => m.id === selectedTarget);

  return (
    <Modal
      title={
        <Space>
          <MergeOutlined />
          模块合并
        </Space>
      }
      open={visible}
      onCancel={handleCancel}
      footer={[
        <Button key="cancel" onClick={handleCancel}>
          取消
        </Button>,
        <Button
          key="merge"
          type="primary"
          icon={<MergeOutlined />}
          onClick={handleMerge}
          disabled={!selectedTarget}
        >
          合并模块
        </Button>
      ]}
      width={600}
    >
      {sourceModule && (
        <div>
          <Alert
            message="模块合并说明"
            description="合并后，源模块的工具和配置将合并到目标模块中，源模块将被删除。建议将功能相近的模块合并以简化流程。"
            type="info"
            showIcon
            style={{ marginBottom: 16 }}
          />

          <Form form={form} layout="vertical">
            <div style={{ marginBottom: 16 }}>
              <Text strong>源模块：</Text>
              <div style={{ 
                padding: 12, 
                border: '1px solid #d9d9d9', 
                borderRadius: 6,
                marginTop: 8,
                backgroundColor: '#fafafa'
              }}>
                <Space>
                  <span style={{ fontSize: 16 }}>{sourceModule.icon}</span>
                  <div>
                    <Text strong style={{ color: sourceModule.color }}>
                      {sourceModule.name}
                    </Text>
                    <br />
                    <Text type="secondary" style={{ fontSize: 12 }}>
                      {sourceModule.type} • 工具数量: {sourceModule.toolCount}
                    </Text>
                  </div>
                  <Tag color={sourceModule.color}>{sourceModule.nodeType}</Tag>
                </Space>
              </div>
            </div>

            <Form.Item
              label="目标模块"
              name="targetModule"
              rules={[{ required: true, message: '请选择目标模块' }]}
            >
              <Select
                placeholder="选择要合并到的目标模块"
                value={selectedTarget}
                onChange={setSelectedTarget}
                size="large"
              >
                {compatibleTargets.map(module => (
                  <Option key={module.id} value={module.id}>
                    <Space>
                      <span>{module.icon}</span>
                      <span>{module.name}</span>
                      <Tag color={module.color} style={{ fontSize: 11 }}>
                        {module.nodeType}
                      </Tag>
                      <Text type="secondary" style={{ fontSize: 11 }}>
                        工具{module.toolCount}
                      </Text>
                    </Space>
                  </Option>
                ))}
              </Select>
            </Form.Item>

            {selectedTargetModule && (
              <div style={{ marginTop: 16 }}>
                <Text strong>合并预览：</Text>
                <div style={{ 
                  padding: 12, 
                  border: '1px solid var(--primary)', 
                  borderRadius: 6,
                  marginTop: 8,
                  backgroundColor: '#f6ffed'
                }}>
                  <Space>
                    <span style={{ fontSize: 16 }}>🔗</span>
                    <div>
                      <Text strong style={{ color: 'var(--primary)' }}>
                        {selectedTargetModule.name} + {sourceModule.name}
                      </Text>
                      <br />
                      <Text type="secondary" style={{ fontSize: 12 }}>
                        合并后工具数量: {selectedTargetModule.toolCount + sourceModule.toolCount}
                      </Text>
                    </div>
                    <Tag color="blue">聚合器</Tag>
                  </Space>
                </div>
              </div>
            )}

            {compatibleTargets.length === 0 && (
              <Alert
                message="无可合并的目标模块"
                description="当前没有适合与此模块合并的目标模块。只有聚合器类型的模块可以进行合并操作。"
                type="warning"
                showIcon
              />
            )}
          </Form>
        </div>
      )}
    </Modal>
  );
} 