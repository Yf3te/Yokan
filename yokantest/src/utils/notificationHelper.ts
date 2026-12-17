import { authFetch } from '@/app/api/apiService';
import { getApiBaseUrl } from '@/utils/apiConfig';

// 通知创建辅助函数
export async function createNotification(params: {
  title: string;
  message: string;
  type: string;
  level?: 'info' | 'success' | 'warning' | 'error';
  task_type?: string;
  task_id?: string;
  project_id?: number;
}) {
  try {
    await authFetch(`${getApiBaseUrl()}/notifications`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        ...params,
        level: params.level || 'info'
      })
    });
  } catch (error) {
    console.error('创建通知失败:', error);
  }
}

// 资产导入辅助函数
export async function importAssetsFromResults(params: {
  assets: Array<{
    type: 'url' | 'port' | 'domain';
    value: string;
    group_name?: string;
    priority?: number;
  }>;
}) {
  try {
    const response = await authFetch(`${getApiBaseUrl()}/assets/import`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json'
      },
      body: JSON.stringify(params)
    });
    return response.ok;
  } catch (error) {
    console.error('导入资产失败:', error);
    return false;
  }
}
