# Yokan


docker buildx build --platform linux/amd64 -f Dockerfile.yokantest2 -t yokan-backend:latest --load .
docker create --name tmp-backend yokan-backend:latest
docker cp tmp-backend:/app/server ./server
docker cp tmp-backend:/app/change_password ./change_password
docker rm tmp-backend
拷出来的 server 就是 linux/amd64 的二进制，直接传到 VPS 用就行。



一体化 Web 渗透测试平台。前端 Next.js + 后端 Go，Docker 一键部署。

---

## 快速启动

```bash
docker compose up -d --build
```

访问 `http://localhost:3159`

---

## 接入 Codex

这个仓库已经暴露了可供 Codex 调用的 MCP 端点；Codex 侧可通过项目级 `.codex/config.toml` 接入（本仓库不发布 agent 工具配置）。

### 1. 启动 Yokan

```bash
docker compose up -d --build
```

### 2. 给 Codex 提供 MCP API Key

默认开发环境 Key 在 `yokantest2/config.env.docker` 里是：

```bash
export YOKAN_MCP_API_KEY="yokan-mcp-default-key-change-in-production"
```

生产环境请改成你自己的随机 Key，并让 `YOKAN_MCP_API_KEY` 与服务端 `MCP_API_KEY` 保持一致。

### 3. 在该项目目录启动 Codex

Codex 会读取项目内的 `.codex/config.toml`，把下面这个 MCP 服务挂进来：

- 地址：`http://127.0.0.1:3159/api/v1/mcp`
- 认证：`Authorization: Bearer $YOKAN_MCP_API_KEY`

连上以后，Codex 就可以直接调用你在 Yokan 中暴露的工具，例如 `port_scan`、`subdomain_enum`、`fingerprint_scan`、`poc_scan` 等。

### 4. 调试连接

可先手动确认工具列表接口是否正常：

```bash
curl -H "Authorization: Bearer $YOKAN_MCP_API_KEY" \
  http://127.0.0.1:3159/api/v1/mcp/tools
```

如果能返回工具列表，Codex 侧通常就能正常发现这些工具。

---

## 修改用户密码

容器运行期间，在宿主机执行：

```bash
docker exec -it yokan-backend ./change_password
```

交互式流程：列出所有用户 → 输入用户名或序号 → 输入新密码（不回显）→ 确认密码。

密码要求：长度 ≥ 8 位，包含大写/小写/数字/特殊字符中至少 3 种。

---

## 功能模块

### 自定义工具导入

在「工具管理」页面，将任意本地命令行工具接入平台统一调度。

**三种接入模式：**

| 模式 | 说明 |
|------|------|
| `external` | 直接调用本地二进制，透传参数 |

**内置模板（一键导入）：**

| 工具 | 命令格式 |
|------|----------|
| Nmap | `nmap -T4 {target} -p {ports} --open` |
| Subfinder | `subfinder -d {domain} -silent -oJ` |
| HttpX | `httpx {url} -timeout {timeout} -silent -json` |
| Nuclei | `nuclei -u {target} -severity {severity} -silent -jsonl` |

占位符 `{参数名}` 由平台在执行时自动填充，支持高级模式配置参数映射和输出解析器。

---

### 自定义工作流（攻击链）

在「信息收集 → 攻击链管理」中，将多个工具/模块串联成自动化流程。

- 可视化节点编排，拖拽连线
- 树状分支流程，上游输出自动作为下游输入
- 支持 9 种模块类型：子域名 → 存活检测 → 端口扫描 → 指纹识别 → 漏洞扫描 → ...
- 实时执行进度，结果跨节点聚合

内置示例：「智能目标识别攻击链」，公司名 → 子域名 → 存活 → 端口 → 漏洞，全自动。

---

### 信息收集

| 功能 | 说明 |
|------|------|
| 子域名枚举 | 多引擎发现，支持字典爆破 + API 查询 |
| 端口扫描 | 内置扫描器 + 外部工具，支持服务识别 |
| 指纹识别 | Web 框架、CMS、中间件识别 |
| 资产收集 | 批量目标管理，项目维度归档 |
| 关联公司查询 | 企业子公司/关联资产发现 |
| 单站渗透 | 单目标综合扫描，集成攻击链 |
| 攻击链编排 | 可视化工作流，多模块串联 |

---

### 漏洞扫描

| 功能 | 说明 |
|------|------|
| POC 管理 | 自定义 POC 导入、去重、缓存 |
| POC 扫描 | 批量目标 × 批量 POC，任务队列管理 |
| 漏洞管理 | 扫描结果归档，按项目/严重性筛选 |

---

### 文件泄露检测

| 功能 | 说明 |
|------|------|
| 路径扫描 | 13 类字典分类扫描（配置/备份/管理后台/日志/数据库等） |
| AI Fuzz | 基于已发现路由做命名风格克隆，智能推断高概率路径 |
| Replay | HTTP 原始报文重放，`§payload§` 标记注入点，实时进度显示 |
| 字典管理 | 内置字典支持自定义追加 |
| 路由发现 | 自动提取 JS/HTML 中的隐藏路由 |

AI Fuzz 工作原理：识别站点命名风格（驼峰/下划线/短横线）→ 业务模块横向扩展（user→role/permission）→ CRUD 变体推断（list→add/edit/delete/export）。

---

### 杂项工具

| 功能 | 说明 |
|------|------|
| 密码爆破 | SSH/FTP/RDP/MySQL/Redis 等协议，支持自定义字典 |
| GitHub 泄露 | 关键词搜索 GitHub 代码，自动识别 Token/密钥/密码 |
| Swagger 采集 | 批量发现并解析 Swagger/OpenAPI 文档 |
| 主机碰撞 | Host 头碰撞检测，发现内网域名绑定 |
| 应用收集 | 批量 URL 存活检测与应用信息采集 |
| 子公司查询 | 企业工商信息关联资产查询 |
| 正则提取 | 批量文本正则匹配，内置常用预设 |
| 文本去重 | 大批量文本去重处理 |
| 文本对比 | Diff 对比两段文本差异 |

---

### 搜索引擎

集成 Fofa / Shodan / Hunter / Quake，统一查询界面。

---

### AI 助手

接入 DeepSeek / 智谱 GLM，支持：
- 渗透测试思路辅助与漏洞分析
- 自然语言调用平台工具（MCP 协议）

---

### 项目管理

所有扫描任务按项目归档，多项目并行，结果跨模块关联。

---

## 技术栈

| 层 | 技术 |
|----|------|
| 前端 | Next.js 15 + React + Ant Design + Tailwind CSS |
| 后端 | Go + Gin + GORM |
| 数据库 | PostgreSQL 16 |
| 部署 | Docker Compose |
| AI | DeepSeek API / 智谱 GLM API |

---

## 目录结构

```
Yokan2/
├── yokantest/              # 前端 Next.js
│   └── src/app/
│       ├── tools/          # 自定义工具管理
│       ├── info-gathering/ # 信息收集 + 攻击链
│       ├── file-leak/      # 文件泄露检测
│       ├── vulnerabilities/# 漏洞扫描
│       ├── misc-tools/     # 杂项工具集
│       ├── search-engines/ # 搜索引擎集成
│       ├── fingerprints/   # 指纹识别
│       ├── projects/       # 项目管理
│       ├── assets/         # 资产管理
│       └── ai/             # AI 助手
├── yokantest2/             # 后端 Go
│   ├── cmd/
│   │   ├── server/         # 主服务
│   │   └── change_password/# 密码修改工具
│   └── internal/
│       ├── api/            # 路由处理器
│       ├── services/       # 业务逻辑
│       └── models/         # 数据模型
├── docker-compose.yml
├── Dockerfile.yokantest
├── Dockerfile.yokantest2
└── docker-compose.yml
```
