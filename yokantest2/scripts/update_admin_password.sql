-- 更新管理员密码
-- 密码: change-me
-- 哈希: CHANGE_ME_BCRYPT_HASH

-- 先删除旧用户（如果存在）
DELETE FROM users WHERE username = 'Yokadmin';

-- 插入新用户
INSERT INTO users (username, password, email, created_at, updated_at) 
VALUES (
    'Yokadmin', 
    'CHANGE_ME_BCRYPT_HASH', 
    'admin@yokan.local',
    CURRENT_TIMESTAMP,
    CURRENT_TIMESTAMP
);

-- 验证插入
SELECT id, username, email, created_at FROM users WHERE username = 'Yokadmin';