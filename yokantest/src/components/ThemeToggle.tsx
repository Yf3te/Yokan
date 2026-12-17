'use client';

import { useTheme } from 'next-themes';
import { Button } from 'antd';
import { useEffect, useState } from 'react';
import { BsSun, BsMoonStars } from 'react-icons/bs';
import { useLanguage } from '../contexts/LanguageContext';

export function ThemeToggle() {
  const { theme, setTheme } = useTheme();
  const { t } = useLanguage();
  const [mounted, setMounted] = useState(false);

  // 确保组件只在客户端渲染，避免水合不匹配
  useEffect(() => {
    setMounted(true);
  }, []);

  if (!mounted) {
    return null;
  }

  const isDarkTheme = theme === 'dark';

  return (
    <Button 
      type="text" 
      onClick={() => setTheme(isDarkTheme ? 'light' : 'dark')}
      icon={isDarkTheme ? <BsSun size={18} /> : <BsMoonStars size={18} />}
      style={{ 
        fontSize: '16px',
        display: 'flex', 
        alignItems: 'center', 
        justifyContent: 'center',
        color: 'var(--foreground)',
        width: '32px',
        height: '32px',
      }}
      title={isDarkTheme ? t('theme.light') : t('theme.dark')}
    />
  );
} 
