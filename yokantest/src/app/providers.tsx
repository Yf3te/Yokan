'use client';

import { ThemeProvider } from 'next-themes';
import { useState, useEffect } from 'react';
import { ConfigProvider, theme as antdTheme, App } from 'antd';
import { AntdRegistry } from '@ant-design/nextjs-registry';
import { LanguageProvider } from '../contexts/LanguageContext';
import { FingerprintProvider } from '../contexts/FingerprintContext';
import { VulnerabilityProvider } from '../contexts/VulnerabilityContext';
import { GlobalStateProvider } from '../contexts/GlobalStateContext';
import { DataCacheProvider } from '../store/dataCache';
import { TaskManagerProvider } from '../contexts/TaskManagerContext';

const sharedComponentTheme = {
  Button: {
    borderRadius: 8,
    defaultShadow: 'none',
    primaryShadow: 'none',
    dangerShadow: 'none',
    controlHeight: 30,
    controlHeightSM: 26,
    controlHeightLG: 38,
    fontWeight: 500,
  },
  Card: {
    borderRadiusLG: 12,
    headerHeight: 42,
    headerHeightSM: 36,
  },
  Collapse: {
    borderRadiusLG: 10,
    headerPadding: '8px 10px',
    contentPadding: '8px 10px',
  },
  Drawer: {
    colorBgElevated: '#0b1420',
  },
  Form: {
    itemMarginBottom: 14,
    labelFontSize: 12,
  },
  Input: {
    activeShadow: 'none',
    paddingBlock: 6,
  },
  InputNumber: {
    activeShadow: 'none',
  },
  Layout: {
    bodyBg: 'transparent',
    headerBg: 'transparent',
    siderBg: 'transparent',
  },
  Menu: {
    activeBarWidth: 0,
    itemBorderRadius: 8,
    itemHeight: 36,
    itemMarginBlock: 2,
    subMenuItemBorderRadius: 8,
  },
  Modal: {
    borderRadiusLG: 12,
    headerBg: 'transparent',
  },
  Select: {
    activeOutlineColor: 'transparent',
  },
  Table: {
    cellPaddingBlock: 8,
    cellPaddingInline: 10,
    cellPaddingBlockSM: 6,
    cellPaddingInlineSM: 8,
    headerBorderRadius: 8,
  },
  Tabs: {
    horizontalMargin: '0',
    horizontalItemPadding: '8px 0',
    titleFontSize: 12,
    cardHeight: 34,
  },
  Tag: {
    borderRadiusSM: 999,
    fontSizeSM: 11,
  },
};

const lightTheme = {
  algorithm: [antdTheme.defaultAlgorithm, antdTheme.compactAlgorithm],
  token: {
    colorPrimary: '#0f62fe',
    colorSuccess: '#16a34a',
    colorWarning: '#f59e0b',
    colorError: '#dc2626',
    colorInfo: '#0f62fe',
    colorLink: '#0f62fe',
    colorText: '#111827',
    colorTextSecondary: '#475467',
    colorTextTertiary: '#667085',
    colorBgBase: '#eff4f9',
    colorBgLayout: '#eff4f9',
    colorBgContainer: '#ffffff',
    colorBgElevated: '#ffffff',
    colorBorder: 'rgba(15, 23, 42, 0.12)',
    colorBorderSecondary: 'rgba(15, 23, 42, 0.06)',
    colorFillSecondary: 'rgba(15, 98, 254, 0.05)',
    colorFillTertiary: 'rgba(15, 98, 254, 0.03)',
    borderRadius: 8,
    borderRadiusSM: 6,
    borderRadiusLG: 12,
    controlHeight: 32,
    controlHeightSM: 28,
    controlHeightLG: 40,
    fontSize: 13,
    fontSizeSM: 12,
    boxShadow: 'none',
    boxShadowSecondary: 'none',
  },
  components: {
    ...sharedComponentTheme,
    Button: {
      ...sharedComponentTheme.Button,
      defaultBg: 'rgba(255, 255, 255, 0.94)',
      defaultBorderColor: 'rgba(15, 23, 42, 0.12)',
      defaultColor: '#475467',
      defaultHoverBg: '#ffffff',
      defaultHoverBorderColor: 'rgba(15, 98, 254, 0.3)',
      defaultHoverColor: '#111827',
    },
    Drawer: {
      ...sharedComponentTheme.Drawer,
      colorBgElevated: '#ffffff',
    },
    Input: {
      ...sharedComponentTheme.Input,
      activeBg: '#ffffff',
      hoverBg: '#ffffff',
      activeBorderColor: '#0f62fe',
      hoverBorderColor: 'rgba(15, 98, 254, 0.36)',
    },
    InputNumber: {
      ...sharedComponentTheme.InputNumber,
      activeBg: '#ffffff',
      hoverBg: '#ffffff',
      activeBorderColor: '#0f62fe',
      hoverBorderColor: 'rgba(15, 98, 254, 0.36)',
    },
    Menu: {
      ...sharedComponentTheme.Menu,
      itemBg: 'transparent',
      itemColor: '#475467',
      itemHoverBg: 'rgba(15, 98, 254, 0.07)',
      itemHoverColor: '#111827',
      itemSelectedBg: 'rgba(15, 98, 254, 0.12)',
      itemSelectedColor: '#111827',
      popupBg: '#ffffff',
      subMenuItemBg: 'transparent',
    },
    Select: {
      ...sharedComponentTheme.Select,
      optionSelectedBg: 'rgba(15, 98, 254, 0.08)',
      optionActiveBg: 'rgba(15, 98, 254, 0.05)',
    },
    Table: {
      ...sharedComponentTheme.Table,
      headerBg: '#f8fafc',
      headerColor: '#475467',
      rowHoverBg: '#eef4ff',
      borderColor: 'rgba(15, 23, 42, 0.08)',
      headerSplitColor: 'rgba(15, 23, 42, 0.08)',
    },
    Tabs: {
      ...sharedComponentTheme.Tabs,
      inkBarColor: '#0f62fe',
      itemColor: '#667085',
      itemHoverColor: '#111827',
      itemSelectedColor: '#111827',
    },
    Tag: {
      ...sharedComponentTheme.Tag,
      defaultBg: 'rgba(15, 98, 254, 0.06)',
      defaultColor: '#0f62fe',
    },
  },
};

const darkTheme = {
  algorithm: [antdTheme.darkAlgorithm, antdTheme.compactAlgorithm],
  token: {
    colorPrimary: '#38bdf8',
    colorSuccess: '#22c55e',
    colorWarning: '#f59e0b',
    colorError: '#ef4444',
    colorInfo: '#38bdf8',
    colorLink: '#38bdf8',
    colorText: '#e6eef8',
    colorTextSecondary: '#9fb0c3',
    colorTextTertiary: '#70839a',
    colorBgBase: '#07111b',
    colorBgLayout: '#07111b',
    colorBgContainer: 'rgba(8, 16, 26, 0.92)',
    colorBgElevated: '#0b1420',
    colorBorder: 'rgba(125, 211, 252, 0.14)',
    colorBorderSecondary: 'rgba(125, 211, 252, 0.06)',
    colorFillSecondary: 'rgba(56, 189, 248, 0.08)',
    colorFillTertiary: 'rgba(56, 189, 248, 0.04)',
    borderRadius: 8,
    borderRadiusSM: 6,
    borderRadiusLG: 12,
    controlHeight: 32,
    controlHeightSM: 28,
    controlHeightLG: 40,
    fontSize: 13,
    fontSizeSM: 12,
    boxShadow: 'none',
    boxShadowSecondary: 'none',
  },
  components: {
    ...sharedComponentTheme,
    Button: {
      ...sharedComponentTheme.Button,
      defaultBg: 'rgba(8, 16, 26, 0.92)',
      defaultBorderColor: 'rgba(125, 211, 252, 0.14)',
      defaultColor: '#9fb0c3',
      defaultHoverBg: 'rgba(56, 189, 248, 0.08)',
      defaultHoverBorderColor: 'rgba(56, 189, 248, 0.32)',
      defaultHoverColor: '#e6eef8',
    },
    Input: {
      ...sharedComponentTheme.Input,
      activeBg: 'rgba(10, 18, 30, 0.9)',
      hoverBg: 'rgba(10, 18, 30, 0.9)',
      activeBorderColor: '#38bdf8',
      hoverBorderColor: 'rgba(56, 189, 248, 0.36)',
    },
    InputNumber: {
      ...sharedComponentTheme.InputNumber,
      activeBg: 'rgba(10, 18, 30, 0.9)',
      hoverBg: 'rgba(10, 18, 30, 0.9)',
      activeBorderColor: '#38bdf8',
      hoverBorderColor: 'rgba(56, 189, 248, 0.36)',
    },
    Menu: {
      ...sharedComponentTheme.Menu,
      itemBg: 'transparent',
      itemColor: '#9fb0c3',
      itemHoverBg: 'rgba(56, 189, 248, 0.08)',
      itemHoverColor: '#e6eef8',
      itemSelectedBg: 'rgba(56, 189, 248, 0.12)',
      itemSelectedColor: '#e6eef8',
      popupBg: '#08101a',
      subMenuItemBg: 'transparent',
    },
    Select: {
      ...sharedComponentTheme.Select,
      optionSelectedBg: 'rgba(56, 189, 248, 0.12)',
      optionActiveBg: 'rgba(56, 189, 248, 0.08)',
    },
    Table: {
      ...sharedComponentTheme.Table,
      headerBg: 'rgba(10, 18, 30, 0.96)',
      headerColor: '#9fb0c3',
      rowHoverBg: 'rgba(56, 189, 248, 0.08)',
      borderColor: 'rgba(125, 211, 252, 0.1)',
      headerSplitColor: 'rgba(125, 211, 252, 0.1)',
    },
    Tabs: {
      ...sharedComponentTheme.Tabs,
      inkBarColor: '#38bdf8',
      itemColor: '#70839a',
      itemHoverColor: '#e6eef8',
      itemSelectedColor: '#e6eef8',
    },
    Tag: {
      ...sharedComponentTheme.Tag,
      defaultBg: 'rgba(56, 189, 248, 0.1)',
      defaultColor: '#7dd3fc',
    },
  },
};

export default function Providers({ children }: { children: React.ReactNode }) {
  const [mounted, setMounted] = useState(false);
  const [currentTheme, setCurrentTheme] = useState(lightTheme);

  // 防止初始渲染时的主题闪烁
  useEffect(() => {
    setMounted(true);
  }, []);

  // 监听主题变化
  useEffect(() => {
    const observer = new MutationObserver((mutations) => {
      mutations.forEach((mutation) => {
        if (mutation.attributeName === 'data-theme') {
          const theme = document.documentElement.getAttribute('data-theme');
          setCurrentTheme(theme === 'dark' ? darkTheme : lightTheme);
        }
      });
    });

    observer.observe(document.documentElement, { attributes: true });
    
    return () => observer.disconnect();
  }, []);

  if (!mounted) {
    return null;
  }

  return (
    <DataCacheProvider>
      <LanguageProvider>
        <GlobalStateProvider>
          <FingerprintProvider>
            <VulnerabilityProvider>
              <ThemeProvider
              attribute="data-theme"
              defaultTheme="system"
              enableSystem
              disableTransitionOnChange
            >
              <AntdRegistry>
                <ConfigProvider theme={currentTheme}>
                    <App>
                      <TaskManagerProvider>
                        {children}
                      </TaskManagerProvider>
                    </App>
                </ConfigProvider>
              </AntdRegistry>
            </ThemeProvider>
            </VulnerabilityProvider>
          </FingerprintProvider>
        </GlobalStateProvider>
      </LanguageProvider>
    </DataCacheProvider>
  );
} 
