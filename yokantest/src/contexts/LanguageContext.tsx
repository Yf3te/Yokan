'use client';

import React, { createContext, useContext, useState, useEffect, ReactNode } from 'react';

type Language = 'zh-CN' | 'en-US';

interface Translations {
  [key: string]: {
    zh: string;
    en: string;
  };
}

const translations: Translations = {
  // 导航菜单
  'nav.dashboard': {
    zh: '仪表板',
    en: 'Dashboard'
  },
  'nav.projects': {
    zh: '项目管理',
    en: 'Project Management'
  },
  'nav.info-gathering': {
    zh: '信息收集配置',
    en: 'Information Gathering'
  },
  'nav.info-gathering-config': {
    zh: '配置管理',
    en: 'Configuration'
  },
  'nav.vulnerabilities': {
    zh: '漏洞管理',
    en: 'Vulnerability Management'
  },
  'nav.poc': {
    zh: 'POC管理',
    en: 'POC Management'
  },

  'nav.fingerprints': {
    zh: '指纹管理',
    en: 'Fingerprint Management'
  },
  'nav.tools': {
    zh: '工具管理',
    en: 'Tool Management'
  },
  'nav.exploit-chains': {
  zh: '攻击链管理',
  en: 'Attack Chains'
},
  'nav.search-engines': {
    zh: '搜索引擎',
    en: 'Search Engines'
  },
  'nav.assets': {
    zh: '资产管理',
    en: 'Asset Management'
  },

  'nav.profile': {
    zh: '个人中心',
    en: 'Profile'
  },
  'nav.settings': {
    zh: '系统设置',
    en: 'Settings'
  },
  
  // 用户菜单
  'user.profile': {
    zh: '个人资料',
    en: 'Profile'
  },
  'user.settings': {
    zh: '账号设置',
    en: 'Account Settings'
  },
  'user.logout': {
    zh: '退出登录',
    en: 'Logout'
  },
  'user.admin': {
    zh: '管理员',
    en: 'Administrator'
  },

  // 主题切换
  'theme.light': {
    zh: '切换到亮色模式',
    en: 'Switch to Light Mode'
  },
  'theme.dark': {
    zh: '切换到暗色模式',
    en: 'Switch to Dark Mode'
  },

  // 语言切换
  'language.switch': {
    zh: '切换语言',
    en: 'Switch Language'
  },

  // 通用按钮
  'common.create': {
    zh: '创建',
    en: 'Create'
  },
  'common.edit': {
    zh: '编辑',
    en: 'Edit'
  },
  'common.delete': {
    zh: '删除',
    en: 'Delete'
  },
  'common.save': {
    zh: '保存',
    en: 'Save'
  },
  'common.cancel': {
    zh: '取消',
    en: 'Cancel'
  },
  'common.confirm': {
    zh: '确认',
    en: 'Confirm'
  },
  'common.search': {
    zh: '搜索',
    en: 'Search'
  },
  'common.refresh': {
    zh: '刷新',
    en: 'Refresh'
  },
  'common.export': {
    zh: '导出',
    en: 'Export'
  },
  'common.import': {
    zh: '导入',
    en: 'Import'
  },

  // 平台标题
  'platform.title': {
    zh: 'Yokan安全平台',
    en: 'Yokan Security Platform'
  }
};

interface LanguageContextType {
  language: Language;
  setLanguage: (lang: Language) => void;
  t: (key: string) => string;
}

const LanguageContext = createContext<LanguageContextType | undefined>(undefined);

export function LanguageProvider({ children }: { children: ReactNode }) {
  const [language, setLanguage] = useState<Language>('zh-CN');

  useEffect(() => {
    // 从localStorage获取保存的语言设置
    const savedLanguage = localStorage.getItem('language') as Language;
    if (savedLanguage && (savedLanguage === 'zh-CN' || savedLanguage === 'en-US')) {
      setLanguage(savedLanguage);
    }

    // 监听语言变化事件
    const handleLanguageChange = (event: CustomEvent<Language>) => {
      setLanguage(event.detail);
    };

    window.addEventListener('languageChange', handleLanguageChange as EventListener);
    
    return () => {
      window.removeEventListener('languageChange', handleLanguageChange as EventListener);
    };
  }, []);

  const t = (key: string): string => {
    const translation = translations[key];
    if (!translation) {
      console.warn(`Translation not found for key: ${key}`);
      return key;
    }
    const lang = language.startsWith('zh') ? 'zh' : 'en';
    return translation[lang] || translation.zh || key;
  };

  const value = {
    language,
    setLanguage: (lang: Language) => {
      setLanguage(lang);
      localStorage.setItem('language', lang);
    },
    t,
  };

  return (
    <LanguageContext.Provider value={value}>
      {children}
    </LanguageContext.Provider>
  );
}

export function useLanguage() {
  const context = useContext(LanguageContext);
  if (context === undefined) {
    throw new Error('useLanguage must be used within a LanguageProvider');
  }
  return context;
}
