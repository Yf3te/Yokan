'use client';

import React from 'react';
import { Result, Button } from 'antd';

interface ErrorBoundaryState {
  hasError: boolean;
  error?: Error;
}

export default class ErrorBoundary extends React.Component<
  { children: React.ReactNode },
  ErrorBoundaryState
> {
  constructor(props: { children: React.ReactNode }) {
    super(props);
    this.state = { hasError: false };
  }

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { hasError: true, error };
  }

  componentDidCatch(error: Error, errorInfo: React.ErrorInfo) {
    console.error('ErrorBoundary caught an error:', error, errorInfo);
  }

  render() {
    if (this.state.hasError) {
      return (
        <div style={{ padding: '50px', textAlign: 'center' }}>
          <Result
            status="error"
            title="页面加载出错"
            subTitle="抱歉，页面在加载过程中出现了问题。"
            extra={[
              <Button type="primary" key="reload" onClick={() => window.location.reload()}>
                重新加载
              </Button>,
              <Button key="home" onClick={() => window.location.href = '/'}>
                返回首页
              </Button>
            ]}
          />
          {process.env.NODE_ENV === 'development' && (
            <details style={{ marginTop: '20px', textAlign: 'left' }}>
              <summary>错误详情</summary>
              <pre style={{ background: '#f5f5f5', padding: '10px', marginTop: '10px' }}>
                {this.state.error?.stack}
              </pre>
            </details>
          )}
        </div>
      );
    }

    return this.props.children;
  }
}

// Hook版本的错误边界（用于函数组件）
export function ErrorFallback({ error, resetError }: { error: Error; resetError: () => void }) {
  return (
    <div style={{ padding: '50px', textAlign: 'center' }}>
      <Result
        status="error"
        title="页面加载出错"
        subTitle="抱歉，页面在加载过程中出现了问题。"
        extra={[
          <Button type="primary" key="retry" onClick={resetError}>
            重试
          </Button>,
          <Button key="home" onClick={() => window.location.href = '/'}>
            返回首页
          </Button>
        ]}
      />
      {process.env.NODE_ENV === 'development' && (
        <details style={{ marginTop: '20px', textAlign: 'left' }}>
          <summary>错误详情</summary>
          <pre style={{ background: '#f5f5f5', padding: '10px', marginTop: '10px' }}>
            {error.stack}
          </pre>
        </details>
      )}
    </div>
  );
}

