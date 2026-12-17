'use client';

import { useState } from 'react';
import { useRouter } from 'next/navigation';
import { Form, Input, Button, App } from 'antd';
import {
  LockOutlined,
  SafetyCertificateOutlined,
  ThunderboltOutlined,
  UserOutlined,
} from '@ant-design/icons';

import { login } from '@/lib/auth';

export default function LoginPage() {
  const { message } = App.useApp();
  const router = useRouter();
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (values: { username: string; password: string }) => {
    setLoading(true);
    try {
      const result = await login({
        username: values.username,
        password: values.password,
      });

      if (result.success) {
        message.success({ content: '身份验证通过，正在进入系统...', key: 'login' });
        window.setTimeout(() => {
          router.push('/dashboard');
        }, 600);
        return;
      }

      message.error(result.message || '登录失败');
    } catch (error: any) {
      console.error('登录错误:', error);
      message.error(error.message || '登录异常');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="app-login-shell app-login-shell--enhanced">
      <section className="app-login-panel app-login-hero-panel">
        <div className="app-login-orb app-login-orb-primary" />
        <div className="app-login-orb app-login-orb-secondary" />

        <div className="app-login-brand">
          <div className="app-login-brand-mark">
            <ThunderboltOutlined />
          </div>
          <div className="app-section-heading">
            <span className="app-login-eyebrow">YOKAN // SECURITY OPERATIONS</span>
            <h1 className="app-section-title">Yokan 安全平台</h1>
            <span className="app-section-meta">冷静、紧凑的统一安全工作台。</span>
          </div>
        </div>

        <div className="app-login-signal-grid" aria-hidden="true">
          <span />
          <span />
          <span />
          <span />
          <span />
          <span />
        </div>

        <div className="app-login-brief">
          <strong>项目、情报、漏洞验证与结果回流统一收口。</strong>
          <span>登录后直接进入控制面，不再铺陈多层说明块。</span>
        </div>

        <div className="app-stat-strip">
          <span className="app-stat-chip">
            <SafetyCertificateOutlined />
            <span>认证</span>
          </span>
          <span className="app-stat-chip">
            <ThunderboltOutlined />
            <span>工作台</span>
          </span>
          <span className="app-stat-chip">
            <LockOutlined />
            <span>闭环</span>
          </span>
        </div>
      </section>

      <section className="app-login-panel app-login-access-panel">
        <div className="app-section-heading app-login-access-head">
          <span className="app-login-eyebrow">ACCESS</span>
          <h2 className="app-section-title">登录</h2>
          <span className="app-section-meta">输入账号与密码后进入系统。</span>
        </div>

        <Form onFinish={handleSubmit} layout="vertical" size="large" className="app-login-form">
          <Form.Item name="username" label="账号" rules={[{ required: true, message: '请输入访问账号' }]}>
            <Input
              prefix={<UserOutlined />}
              placeholder="admin"
            />
          </Form.Item>

          <Form.Item name="password" label="密码" rules={[{ required: true, message: '请输入访问密钥' }]}>
            <Input.Password
              prefix={<LockOutlined />}
              placeholder="••••••••"
            />
          </Form.Item>

          <Form.Item className="app-login-submit">
            <Button type="primary" htmlType="submit" loading={loading} block>
              {loading ? '验证中' : '进入工作台'}
            </Button>
          </Form.Item>
        </Form>

        <div className="app-login-footnote">
          <span>认证入口</span>
          <span>{new Date().getFullYear()} Yokan</span>
        </div>
      </section>
    </div>
  );
}
