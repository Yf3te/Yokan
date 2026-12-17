export interface ToolImportConfig {
  name: string;
  module: string;
  execution_type: string;
  path: string;
  description: string;
  config: {
    param_mapping: { [key: string]: string };
    default_args: string[];
    output_parser: {
      type: string;
      fields: string[];
    };
  };
}

export interface ExternalToolConfig {
  name: string;
  type: string;
  command: string;
  args: string[];
  output_format: string;
  description?: string;
}

export interface Tool {
  id: number;
  name: string;
  module: string;
  execution_type: string;
  description?: string;
  enabled: boolean;
  accepted_data_types?: string; // JSON字符串
  output_data_types?: string; // 输出数据类型（JSON数组）
  command?: string;
  path?: string;
  parameters?: string;
  
  // 性能配置
  threads?: number;
  concurrency?: number;
  timeout?: number;
  
  // 外部工具配置
  tool_file_type?: string;
  tool_file_name?: string;
  tool_args?: string;
  output_type?: string;
  output_file_path?: string;
  file_format?: string;
  extract_column?: string;
  extract_regex?: string;
  
  created_at: string;
  updated_at: string;
}

export interface ToolExecutionResult {
  success: boolean;
  output: string;
  data?: any;
  error?: string;
  execution_time?: number;
} 