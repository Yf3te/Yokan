-- 创建管理员用户脚本
-- 使用方法: psql -h 203.0.113.187 -p 5432 -U postgres -d yokandb -f create_admin_user.sql

-- 确保users表存在
CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    username VARCHAR(255) UNIQUE NOT NULL,
    password VARCHAR(255) NOT NULL,
    email VARCHAR(255) UNIQUE NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- 删除已存在的Yokadmin用户（如果有）
DELETE FROM users WHERE username = 'Yokadmin';

-- 插入新的管理员用户
-- 用户名: Yokadmin
-- 密码: change-me
-- 密码哈希使用 bcrypt 算法生成 (cost=14)
INSERT INTO users (username, password, email, created_at, updated_at) 
VALUES (
    'Yokadmin',
    'CHANGE_ME_BCRYPT_HASH',
    'admin@yokan.local',
    CURRENT_TIMESTAMP,
    CURRENT_TIMESTAMP
);

-- 验证用户创建成功
SELECT id, username, email, created_at FROM users WHERE username = 'Yokadmin';

-- 输出成功消息
\echo '======================================'
\echo '✅ 管理员用户创建成功!'
\echo '用户名: Yokadmin'
\echo '密码: change-me'
\echo '登录地址: http://localhost:3000/login'
\echo '======================================'