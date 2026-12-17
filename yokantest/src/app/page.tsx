'use client';

import { useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import { ThunderboltOutlined } from '@ant-design/icons';

export default function HomePage() {
  const router = useRouter();
  const [checking, setChecking] = useState(true);

  useEffect(() => {
    // 检查登录凭证
    const token = localStorage.getItem('token');
    
    if (token) {
      // 有凭证，跳转到仪表盘
      router.replace('/dashboard');
    } else {
      // 无凭证，跳转到登录页
      router.replace('/login');
    }
    
    setChecking(false);
  }, [router]);

  if (!checking) return null;

  return (
    <div className="app-entry-shell">
      <section className="app-entry-card">
        <div className="app-login-brand-mark">
          <ThunderboltOutlined />
        </div>
        <div className="app-entry-title">正在验证身份</div>
        <div className="app-entry-spinner" />
      </section>
    </div>
  );
}
