/**
 * 主题工具函数
 * 提供主题相关的颜色和样式
 *
 * 主题风格：
 * - Light: 白深蓝 macOS 风格 - 清新优雅的渐变背景，深蓝色主色调
 * - Dark: 黑绿蓝 macOS 风格 - 深邃科技感，绿色和蓝色点缀
 */

// 主题颜色配置 - macOS 风格
export const themeColors = {
  light: {
    // 主色调 - 深蓝色（白深蓝主题）
    primary: '#0066CC',           // 深蓝色
    primaryHover: '#0052A3',      // 更深的蓝
    primaryLight: '#3399FF',      // 浅蓝色
    
    // 功能色
    success: '#28A745',           // 绿色
    warning: '#FFC107',           // 橙色
    danger: '#DC3545',            // 红色
    info: '#17A2B8',              // 青色
    
    // 背景 - 纯白色为主
    background: 'linear-gradient(135deg, #FFFFFF 0%, #F8F9FA 50%, #FFFFFF 100%)',
    backgroundSolid: '#FFFFFF',   // 纯白背景
    
    // 前景和文字
    foreground: '#212529',        // 深灰黑文字
    text: '#212529',
    textSecondary: '#6C757D',     // 次要文字灰
    textTertiary: '#ADB5BD',      // 三级文字
    
    // 边框和分隔
    border: 'rgba(0, 102, 204, 0.2)',
    borderLight: 'rgba(0, 102, 204, 0.1)',
    divider: 'rgba(0, 0, 0, 0.1)',
    
    // 卡片和容器 - 白色为主
    cardBg: 'rgba(255, 255, 255, 0.95)',
    cardBgSolid: '#FFFFFF',
    sidebarBg: 'rgba(255, 255, 255, 0.98)',
    headerBg: 'rgba(255, 255, 255, 0.95)',
    inputBg: 'rgba(255, 255, 255, 1)',
    
    // 磨砂玻璃效果
    glassBg: 'rgba(255, 255, 255, 0.9)',
    glassBlur: 'blur(20px)',
    glassBorder: 'rgba(0, 102, 204, 0.15)',
    glassShadow: '0 4px 20px rgba(0, 102, 204, 0.1)',
    
    // 悬停和激活状态
    hoverBg: 'rgba(0, 102, 204, 0.05)',
    activeBg: 'rgba(0, 102, 204, 0.1)',
    selectedBg: 'rgba(0, 102, 204, 0.08)',
    
    // 阴影
    shadow: '0 2px 8px rgba(0, 0, 0, 0.1)',
    shadowLarge: '0 4px 16px rgba(0, 0, 0, 0.15)',
  },
  dark: {
    // 主色调 - 蓝色和绿色（黑蓝绿主题）
    primary: '#00BFFF',           // 深天蓝色
    primaryHover: '#0099CC',      // 深蓝
    primaryLight: '#00FF7F',      // 春绿色
    
    // 功能色
    success: '#00FF7F',           // 春绿色
    warning: '#FFD700',           // 金色
    danger: '#FF4444',            // 红色
    info: '#00BFFF',              // 深天蓝
    
    // 背景 - 纯黑色为主
    background: 'linear-gradient(135deg, #000000 0%, #0A0A0A 50%, #000000 100%)',
    backgroundSolid: '#000000',   // 纯黑背景
    
    // 前景和文字
    foreground: '#FFFFFF',        // 纯白文字
    text: '#FFFFFF',
    textSecondary: '#B0B0B0',     // 次要文字灰
    textTertiary: '#808080',      // 三级文字
    
    // 边框和分隔
    border: 'rgba(0, 191, 255, 0.3)',
    borderLight: 'rgba(0, 191, 255, 0.15)',
    divider: 'rgba(255, 255, 255, 0.1)',
    
    // 卡片和容器 - 深黑色（半透明以显示粒子背景）
    cardBg: 'rgba(10, 10, 10, 0.75)',
    cardBgSolid: '#0A0A0A',
    sidebarBg: 'rgba(0, 0, 0, 0.85)',
    headerBg: 'rgba(10, 10, 10, 0.8)',
    inputBg: 'rgba(20, 20, 20, 0.85)',
    
    // 磨砂玻璃效果
    glassBg: 'rgba(10, 10, 10, 0.6)',
    glassBlur: 'blur(20px)',
    glassBorder: 'rgba(0, 191, 255, 0.2)',
    glassShadow: '0 4px 20px rgba(0, 191, 255, 0.2)',
    
    // 悬停和激活状态
    hoverBg: 'rgba(0, 191, 255, 0.15)',
    activeBg: 'rgba(0, 191, 255, 0.25)',
    selectedBg: 'rgba(0, 191, 255, 0.2)',
    
    // 阴影
    shadow: '0 2px 8px rgba(0, 191, 255, 0.3)',
    shadowLarge: '0 4px 16px rgba(0, 191, 255, 0.4)',
  }
};

/**
 * 获取当前主题
 */
export const getCurrentTheme = (): 'light' | 'dark' => {
  if (typeof window === 'undefined') return 'dark';
  
  const theme = document.documentElement.getAttribute('data-theme');
  return theme === 'light' ? 'light' : 'dark';
};

/**
 * 获取主题颜色
 */
export const getThemeColor = (colorKey: keyof typeof themeColors.light): string => {
  const theme = getCurrentTheme();
  return themeColors[theme][colorKey];
};

/**
 * 获取自适应样式对象
 */
export const getAdaptiveStyle = (lightStyle: React.CSSProperties, darkStyle: React.CSSProperties): React.CSSProperties => {
  const theme = getCurrentTheme();
  return theme === 'light' ? lightStyle : darkStyle;
};

/**
 * 获取自适应颜色
 */
export const getAdaptiveColor = (lightColor: string, darkColor: string): string => {
  const theme = getCurrentTheme();
  return theme === 'light' ? lightColor : darkColor;
};

/**
 * 获取主题相关的Ant Design样式
 */
export const getThemeAntdStyle = () => {
  const theme = getCurrentTheme();
  const colors = themeColors[theme];
  
  return {
    backgroundColor: colors.cardBg,
    borderColor: colors.border,
    color: colors.text,
  };
};

/**
 * 获取按钮的主题样式
 */
export const getButtonThemeStyle = (type: 'primary' | 'default' | 'danger' = 'primary') => {
  const theme = getCurrentTheme();
  const colors = themeColors[theme];
  
  const baseStyle = {
    borderRadius: '8px',
    transition: 'all 0.3s cubic-bezier(0.4, 0, 0.2, 1)',
    fontWeight: 500,
  };
  
  switch (type) {
    case 'primary':
      return {
        ...baseStyle,
        backgroundColor: colors.primary,
        borderColor: colors.primary,
        color: '#ffffff',
        boxShadow: `0 2px 8px ${colors.primary}40`,
      };
    case 'danger':
      return {
        ...baseStyle,
        backgroundColor: colors.danger,
        borderColor: colors.danger,
        color: '#ffffff',
        boxShadow: `0 2px 8px ${colors.danger}40`,
      };
    default:
      return {
        ...baseStyle,
        backgroundColor: 'transparent',
        borderColor: colors.border,
        color: colors.text,
      };
  }
};

/**
 * 获取输入框的主题样式
 */
export const getInputThemeStyle = () => {
  const theme = getCurrentTheme();
  const colors = themeColors[theme];
  
  return {
    backgroundColor: colors.inputBg,
    borderColor: colors.borderLight,
    color: colors.text,
    borderRadius: '8px',
    transition: 'all 0.3s ease',
  };
};

/**
 * 获取卡片的主题样式
 */
export const getCardThemeStyle = () => {
  const theme = getCurrentTheme();
  const colors = themeColors[theme];
  
  return {
    backgroundColor: colors.cardBg,
    backdropFilter: colors.glassBlur,
    WebkitBackdropFilter: colors.glassBlur,
    border: `1px solid ${colors.glassBorder}`,
    borderRadius: '16px',
    boxShadow: colors.glassShadow,
    transition: 'all 0.3s cubic-bezier(0.4, 0, 0.2, 1)',
  };
};

/**
 * 获取标签的主题样式
 */
export const getTagThemeStyle = (color?: string) => {
  const theme = getCurrentTheme();
  const colors = themeColors[theme];
  
  if (color) {
    return {
      backgroundColor: `${color}20`,
      borderColor: `${color}60`,
      color: theme === 'light' ? color : '#ffffff',
      borderRadius: '6px',
    };
  }
  
  return {
    backgroundColor: `${colors.primary}20`,
    borderColor: `${colors.primary}60`,
    color: colors.text,
    borderRadius: '6px',
  };
};

/**
 * 获取侧边栏样式
 */
export const getSidebarStyle = () => {
  const theme = getCurrentTheme();
  const colors = themeColors[theme];
  
  return {
    backgroundColor: colors.sidebarBg,
    backdropFilter: colors.glassBlur,
    WebkitBackdropFilter: colors.glassBlur,
    borderRight: `1px solid ${colors.border}`,
    boxShadow: theme === 'light'
      ? '4px 0 24px rgba(0, 122, 255, 0.08)'
      : '4px 0 24px rgba(0, 217, 255, 0.15)',
  };
};

/**
 * 监听主题变化的Hook
 */
export const useThemeColors = () => {
  const [colors, setColors] = React.useState(() => {
    const theme = getCurrentTheme();
    return themeColors[theme];
  });
  
  React.useEffect(() => {
    const updateColors = () => {
      const theme = getCurrentTheme();
      setColors(themeColors[theme]);
    };
    
    // 监听主题变化
    const observer = new MutationObserver((mutations) => {
      mutations.forEach((mutation) => {
        if (mutation.attributeName === 'data-theme') {
          updateColors();
        }
      });
    });
    
    observer.observe(document.documentElement, { attributes: true });
    
    return () => observer.disconnect();
  }, []);
  
  return colors;
};

// 导入React用于useThemeColors hook
import React from 'react';
