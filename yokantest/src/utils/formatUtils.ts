/**
 * 共享的数据格式化工具函数
 * 确保工具管理页面和攻击链进度页面使用相同的格式化逻辑
 */

/**
 * 格式化工具输出结果（与工具管理页面完全一致）
 */
export const formatResultData = (result: any): string => {
  if (!result) {
    return '暂无输出数据';
  }

  // 🔥 优先使用解析后的结构化数据数组（CSV/文件解析结果）
  const payload = result.data || {};
  const structuredArray =
    (payload.data && Array.isArray(payload.data) && payload.data) ||
    (payload.items && Array.isArray(payload.items) && payload.items);

  if (structuredArray) {
    // 提取value字段并格式化显示
    const extractedValues = structuredArray
      .map((item: any) => {
        if (typeof item === 'string') {
          return item;
        } else if (item && typeof item === 'object' && item.value) {
          return item.value;
        } else {
          return JSON.stringify(item);
        }
      })
      .filter((v: string) => v && v.trim() !== '');
    
    if (extractedValues.length > 0) {
      return extractedValues.join('\n');
    }
  }

  // 其次使用解析结果中的 output 字段（文件解析后的纯文本）
  if (payload.output && typeof payload.output === 'string' && payload.output.trim() !== '') {
    return payload.output;
  }

  // 再次回退：使用顶层 output 字段（命令行输出）
  if (result.output && typeof result.output === 'string' && result.output.trim() !== '') {
    return result.output;
  }
  
  // 🔥 文件泄露结果特殊处理（支持task_id格式）
  if (result.task_id || (result.data && result.data.task_id)) {
    const taskId = result.task_id || result.data.task_id;
    const status = result.status || result.data?.status || 'unknown';
    
    // 如果有results数组，显示文件泄露结果
    if (result.results && Array.isArray(result.results)) {
      const fileCount = result.results.length;
      const summary = `📊 文件泄露扫描结果 (任务ID: ${taskId})\n状态: ${status}\n发现文件: ${fileCount} 个\n\n`;
      const fileList = result.results.map((file: any, index: number) => {
        const url = file.full_url || file.url || file.file_path || '未知';
        const statusCode = file.status_code || '-';
        const source = file.source || '-';
        return `${index + 1}. [${statusCode}] ${url} (来源: ${source})`;
      }).join('\n');
      return summary + fileList;
    }
    
    // 如果data中有results
    if (result.data && result.data.results && Array.isArray(result.data.results)) {
      const fileCount = result.data.results.length;
      const summary = `📊 文件泄露扫描结果 (任务ID: ${taskId})\n状态: ${status}\n发现文件: ${fileCount} 个\n\n`;
      const fileList = result.data.results.map((file: any, index: number) => {
        const url = file.full_url || file.url || file.file_path || '未知';
        const statusCode = file.status_code || '-';
        const source = file.source || '-';
        return `${index + 1}. [${statusCode}] ${url} (来源: ${source})`;
      }).join('\n');
      return summary + fileList;
    }
    
    // 只有task_id，没有结果
    return `📊 文件泄露扫描任务 (ID: ${taskId})\n状态: ${status}\n\n💡 提示: 请访问 /file-leak 页面查看实时结果`;
  }
  
  // URL资产构造器特殊处理
  if (result.data && result.data.urls && Array.isArray(result.data.urls)) {
    const urls = result.data.urls;
    return urls.map((url: string, index: number) => `${index + 1}. ${url}`).join('\n');
  }
  
  // 如果有data字段且包含results数组，格式化显示
  if (result.data && result.data.results && Array.isArray(result.data.results)) {
    return result.data.results.map((item: any, index: number) => `${index + 1}. ${typeof item === 'string' ? item : JSON.stringify(item)}`).join('\n');
  }
  
  // 如果有results字段，格式化显示
  if (result.results && Array.isArray(result.results)) {
    return result.results.map((item: any, index: number) => `${index + 1}. ${typeof item === 'string' ? item : JSON.stringify(item)}`).join('\n');
  }
  
  // 如果有data字段，尝试JSON格式化
  if (result.data) {
    try {
      return JSON.stringify(result.data, null, 2);
    } catch {
      return String(result.data);
    }
  }
  
  // 如果是字符串，直接返回
  if (typeof result === 'string') {
    return result;
  }
  
  // 最后尝试JSON格式化整个result
  try {
    return JSON.stringify(result, null, 2);
  } catch {
    return String(result);
  }
};

/**
 * 格式化工具输入参数（与工具管理页面输入框格式一致）
 */
export const formatInputData = (inputData: any): string => {
  if (!inputData) {
    return '暂无输入数据';
  }
  
  // 如果是字符串，直接返回（与工具管理页面输入框格式一致）
  if (typeof inputData === 'string') {
    return inputData;
  }
  
  // 如果是数组，提取值并按行显示（与工具管理页面输入框格式一致）
  if (Array.isArray(inputData)) {
    if (inputData.length === 0) {
      return '输入数据为空数组';
    }
    
    const extractedValues = [];
    
    for (const item of inputData) {
      if (typeof item === 'string') {
        extractedValues.push(item);
      } else if (typeof item === 'object' && item !== null) {
        // 🔥 根据数据的 type 字段决定提取优先级
        const dataType = item.type?.toLowerCase() || '';
        let valueFields: string[];
        
        if (dataType === 'ip') {
          // IP类型数据：优先提取 ip 字段
          valueFields = ['ip', 'main_ip', 'value', 'host', 'target'];
        } else if (dataType === 'domain') {
          // 域名类型数据：优先提取 domain 字段
          valueFields = ['domain', 'subdomain', 'value', 'host', 'target'];
        } else {
          // 其他类型：使用默认顺序
          valueFields = ['value', 'url', 'ip', 'domain', 'target', 'host'];
        }
        
        let extractedValue = '';
        for (const field of valueFields) {
          if (item[field] && typeof item[field] === 'string') {
            extractedValue = item[field];
            break;
          }
        }
        
        if (extractedValue) {
          extractedValues.push(extractedValue);
        }
      }
    }
    
    // 返回纯文本格式，每行一个值（与工具管理页面输入框格式一致）
    return extractedValues.join('\n');
  }
  
  // 如果是对象，尝试JSON格式化
  try {
    return JSON.stringify(inputData, null, 2);
  } catch {
    return String(inputData);
  }
}; 
