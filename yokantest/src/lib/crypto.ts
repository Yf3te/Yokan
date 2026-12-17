/**
 * 加密和工具库
 * 使用Web Crypto API实现安全的加密机制
 *
 * ⚠️ 注意：已移除前端密钥和签名相关代码
 * 认证现在完全依赖后端JWT和HttpOnly Cookie
 */

/**
 * SHA-256哈希（保留用于其他用途）
 */
export async function sha256(message: string): Promise<string> {
  const msgBuffer = new TextEncoder().encode(message);
  const hashBuffer = await crypto.subtle.digest('SHA-256', msgBuffer);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
}

/**
 * 加密数据（AES-GCM）
 */
export async function encryptData(data: string, key: string): Promise<string> {
  const keyHash = await sha256(key);
  const keyBuffer = new TextEncoder().encode(keyHash.substring(0, 32));
  
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    keyBuffer,
    { name: 'AES-GCM' },
    false,
    ['encrypt']
  );
  
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const dataBuffer = new TextEncoder().encode(data);
  
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    cryptoKey,
    dataBuffer
  );
  
  // 组合IV和加密数据
  const combined = new Uint8Array(iv.length + encrypted.byteLength);
  combined.set(iv);
  combined.set(new Uint8Array(encrypted), iv.length);
  
  // 转换为Base64
  return btoa(String.fromCharCode(...combined));
}

/**
 * 解密数据（AES-GCM）
 */
export async function decryptData(encryptedData: string, key: string): Promise<string> {
  const keyHash = await sha256(key);
  const keyBuffer = new TextEncoder().encode(keyHash.substring(0, 32));
  
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    keyBuffer,
    { name: 'AES-GCM' },
    false,
    ['decrypt']
  );
  
  // 从Base64解码
  const combined = Uint8Array.from(atob(encryptedData), c => c.charCodeAt(0));
  
  // 分离IV和加密数据
  const iv = combined.slice(0, 12);
  const encrypted = combined.slice(12);
  
  const decrypted = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv },
    cryptoKey,
    encrypted
  );
  
  return new TextDecoder().decode(decrypted);
}

/**
 * 生成随机字符串
 */
export function generateRandomString(length: number = 32): string {
  const array = new Uint8Array(length);
  crypto.getRandomValues(array);
  return Array.from(array, byte => byte.toString(16).padStart(2, '0')).join('');
}

/**
 * 密码强度检查
 */
export function checkPasswordStrength(password: string): {
  score: number;
  feedback: string[];
} {
  const feedback: string[] = [];
  let score = 0;
  
  if (password.length >= 8) score += 1;
  else feedback.push('密码长度至少8位');
  
  if (password.length >= 12) score += 1;
  
  if (/[a-z]/.test(password)) score += 1;
  else feedback.push('需要包含小写字母');
  
  if (/[A-Z]/.test(password)) score += 1;
  else feedback.push('需要包含大写字母');
  
  if (/[0-9]/.test(password)) score += 1;
  else feedback.push('需要包含数字');
  
  if (/[^a-zA-Z0-9]/.test(password)) score += 1;
  else feedback.push('需要包含特殊字符');
  
  return { score, feedback };
}