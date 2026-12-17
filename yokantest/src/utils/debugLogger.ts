import { isFrontendDebugEnabled } from '@/utils/frontendDebug';

// 调试日志工具
export class DebugLogger {
  private static logs: string[] = [];
  private static maxLogs = 1000;

  static log(level: 'INFO' | 'WARN' | 'ERROR', component: string, message: string, data?: any) {
    if (!isFrontendDebugEnabled()) {
      return;
    }

    const timestamp = new Date().toISOString();
    const logEntry = `[${timestamp}] [${level}] [${component}] ${message}`;
    
    // 添加到内存日志
    this.logs.push(logEntry);
    if (data) {
      this.logs.push(`  Data: ${JSON.stringify(data, null, 2)}`);
    }
    
    // 保持日志数量限制
    if (this.logs.length > this.maxLogs) {
      this.logs = this.logs.slice(-this.maxLogs);
    }
    
    // 调试模式下才输出到浏览器控制台，避免大批量任务刷屏拖慢 UI。
    globalThis.console?.debug?.(logEntry, data || '');
    
    // 尝试保存到本地存储
    try {
      localStorage.setItem('tools_debug_logs', this.logs.join('\n'));
    } catch (e) {
      globalThis.console?.warn?.('无法保存日志到本地存储:', e);
    }
  }

  static info(component: string, message: string, data?: any) {
    this.log('INFO', component, message, data);
  }

  static warn(component: string, message: string, data?: any) {
    this.log('WARN', component, message, data);
  }

  static error(component: string, message: string, data?: any) {
    this.log('ERROR', component, message, data);
  }

  static getLogs(): string[] {
    return [...this.logs];
  }

  static downloadLogs() {
    try {
      const logContent = this.logs.join('\n');
      const blob = new Blob([logContent], { type: 'text/plain' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `tools_debug_${new Date().toISOString().split('T')[0]}.log`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      globalThis.console?.debug?.('日志文件已下载');
    } catch (error) {
      globalThis.console?.error?.('下载日志失败:', error);
    }
  }

  static clearLogs() {
    this.logs = [];
    try {
      localStorage.removeItem('tools_debug_logs');
    } catch (e) {
      globalThis.console?.warn?.('无法清除本地存储的日志:', e);
    }
  }

  // 初始化错误监听
  static initGlobalErrorHandler() {
    if (!isFrontendDebugEnabled()) {
      return;
    }
    // JavaScript错误
    window.addEventListener('error', (event) => {
      this.error('GLOBAL', `JavaScript错误: ${event.message}`, {
        filename: event.filename,
        lineno: event.lineno,
        colno: event.colno,
        error: event.error?.stack
      });
    });

    // Promise错误
    window.addEventListener('unhandledrejection', (event) => {
      this.error('GLOBAL', `未处理的Promise错误: ${event.reason}`, {
        reason: event.reason
      });
    });

    // 不再 monkey-patch console.error：React 高频错误/警告刷屏时会拖慢 UI。
    // 需要 React 诊断时手动开启浏览器 DevTools 或接入 ErrorBoundary。
  }
}

// 自动初始化全局错误处理
if (typeof window !== 'undefined' && isFrontendDebugEnabled()) {
  DebugLogger.initGlobalErrorHandler();
}


