package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"yokantest2/internal/models"
)

// MCP (Model Context Protocol) Handler
// 实现 MCP over HTTP/SSE，让 AI 模型可以直接调用 Yokan 的渗透工具

// MCPRequest JSON-RPC 2.0 请求
type MCPRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      interface{}     `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// MCPResponse JSON-RPC 2.0 响应
type MCPResponse struct {
	JSONRPC string      `json:"jsonrpc"`
	ID      interface{} `json:"id"`
	Result  interface{} `json:"result,omitempty"`
	Error   *MCPError   `json:"error,omitempty"`
}

// MCPError JSON-RPC 错误
type MCPError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// MCPTool 工具定义
type MCPTool struct {
	Name        string      `json:"name"`
	Description string      `json:"description"`
	InputSchema interface{} `json:"inputSchema"`
}

// MCPHandler MCP 处理器
type MCPHandler struct {
	DB                    *gorm.DB
	InfoGatheringHandler  *InfoGatheringHandler
	FingerprintAPIHandler *FingerprintAPIHandler
	FileLeakHandler       *FileLeakHandler
	POCHandler            *POCHandler
}

// NewMCPHandler 创建 MCP 处理器
func NewMCPHandler(db *gorm.DB) *MCPHandler {
	return &MCPHandler{DB: db}
}

// 定义所有可用工具
var mcpTools = []MCPTool{
	// ===== 信息收集 =====
	{
		Name:        "port_scan",
		Description: "对目标进行端口扫描，识别开放端口和服务",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"target":    map[string]interface{}{"type": "string", "description": "扫描目标，支持 IP、域名、CIDR、多行目标"},
				"ports":     map[string]interface{}{"type": "string", "description": "端口范围，如 1-1000、80,443,8080、top100、web"},
				"threads":   map[string]interface{}{"type": "integer", "description": "并发线程数"},
				"timeout":   map[string]interface{}{"type": "integer", "description": "单端口超时（毫秒）"},
				"pre_check": map[string]interface{}{"type": "boolean", "description": "是否先测活，默认 true"},
			},
			"required": []string{"target"},
		},
	},
	{
		Name:        "subdomain_enum",
		Description: "对目标域名进行子域名收集，支持搜索引擎被动收集、JS 爬取、区域传送、排列变异、泛解析过滤与可选爆破等方式",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"domain":            map[string]interface{}{"type": "string", "description": "单个主域名，兼容旧调用，如 example.com"},
				"domains":           map[string]interface{}{"type": "string", "description": "目标域名列表，换行分隔，推荐使用此字段"},
				"timeout":           map[string]interface{}{"type": "integer", "description": "超时时间（秒），默认 300"},
				"threads":           map[string]interface{}{"type": "integer", "description": "线程数，默认 50"},
				"use_brute":         map[string]interface{}{"type": "boolean", "description": "是否启用 DNS 字典爆破"},
				"use_js_crawl":      map[string]interface{}{"type": "boolean", "description": "是否启用 JS/Header 爬取"},
				"use_zone_transfer": map[string]interface{}{"type": "boolean", "description": "是否尝试 DNS 区域传送"},
				"use_permutation":   map[string]interface{}{"type": "boolean", "description": "是否启用排列变异"},
				"filter_wildcard":   map[string]interface{}{"type": "boolean", "description": "是否过滤泛解析结果"},
			},
		},
	},
	{
		Name:        "url_check",
		Description: "批量检测 URL 存活状态，获取标题、状态码、响应大小等信息",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"urls":    map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "URL 列表"},
				"timeout": map[string]interface{}{"type": "integer", "description": "超时时间（秒），默认 10"},
			},
			"required": []string{"urls"},
		},
	},
	{
		Name:        "host_collision",
		Description: "Host 碰撞检测，通过修改 Host 头访问目标，发现内网系统",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"ip":       map[string]interface{}{"type": "string", "description": "目标 IP 地址"},
				"hosts":    map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "要碰撞的 Host 列表"},
				"protocol": map[string]interface{}{"type": "string", "description": "协议：http、https、both，默认 both"},
				"timeout":  map[string]interface{}{"type": "integer", "description": "单次请求超时时间（秒），默认 5"},
			},
			"required": []string{"ip", "hosts"},
		},
	},
	{
		Name:        "dns_resolve",
		Description: "DNS 域名解析，支持多种记录类型（A/AAAA/CNAME/MX/TXT/NS/SOA），自动检测 CDN 并尝试绕过获取真实 IP",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"domains":      map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "域名列表，支持单个或多个域名"},
				"domain":       map[string]interface{}{"type": "string", "description": "单个域名（与 domains 二选一）"},
				"record_types": map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "记录类型列表，如 [\"A\", \"CNAME\", \"MX\"]，默认查询所有类型"},
				"bypass_cdn":   map[string]interface{}{"type": "boolean", "description": "是否尝试绕过 CDN 获取真实 IP，默认 true"},
			},
		},
	},
	// ===== 指纹识别 =====
	{
		Name:        "fingerprint_scan",
		Description: "对 URL 进行 Web 指纹识别，识别目标使用的技术栈、框架、CMS 等",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"url": map[string]interface{}{"type": "string", "description": "目标 URL，如 https://example.com"},
			},
			"required": []string{"url"},
		},
	},
	{
		Name:        "fingerprint_batch_scan",
		Description: "批量对多个 URL 进行 Web 指纹识别",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"urls":        map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "目标 URL 列表"},
				"concurrency": map[string]interface{}{"type": "integer", "description": "并发数"},
				"timeout":     map[string]interface{}{"type": "integer", "description": "单目标超时（秒）"},
				"scan_mode":   map[string]interface{}{"type": "string", "description": "扫描模式，默认 precise"},
			},
			"required": []string{"urls"},
		},
	},
	{
		Name:        "get_fingerprint_rules",
		Description: "获取指纹库中的指纹规则列表，用于了解可识别的技术栈",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"keyword": map[string]interface{}{"type": "string", "description": "搜索关键词，如 Apache、WordPress"},
				"limit":   map[string]interface{}{"type": "integer", "description": "返回数量，默认 20"},
			},
		},
	},
	// ===== 文件泄露扫描 =====
	{
		Name:        "file_leak_scan",
		Description: "对目标 URL 进行文件泄露扫描，发现备份文件、配置文件、敏感路径等",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"url": map[string]interface{}{"type": "string", "description": "目标 URL，如 https://example.com"},
				"mode": map[string]interface{}{
					"type":        "string",
					"description": "兼容旧调用的单一模式：wayback、crawl、crawler、dict、smart_dict、backup",
					"enum":        []string{"wayback", "crawl", "crawler", "dict", "smart_dict", "backup"},
				},
				"scan_modes": map[string]interface{}{
					"type":        "array",
					"items":       map[string]interface{}{"type": "string"},
					"description": "推荐使用的扫描模式列表，可选 wayback/crawler/smart_dict/backup",
				},
				"concurrency":  map[string]interface{}{"type": "integer", "description": "扫描并发，默认 50"},
				"timeout":      map[string]interface{}{"type": "integer", "description": "单请求超时（秒），默认 300"},
				"verify_files": map[string]interface{}{"type": "boolean", "description": "是否验证文件内容，默认 true"},
			},
			"required": []string{"url"},
		},
	},
	{
		Name:        "file_leak_quick_scan",
		Description: "快速文件泄露扫描，使用内置字典快速检测常见敏感文件",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"url":           map[string]interface{}{"type": "string", "description": "目标 URL"},
				"dict_category": map[string]interface{}{"type": "string", "description": "字典分类，如 backup、config、admin"},
			},
			"required": []string{"url"},
		},
	},
	// ===== POC 漏洞利用 =====
	{
		Name:        "get_poc_list",
		Description: "获取 POC 漏洞利用脚本列表，用于了解可测试的漏洞",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"keyword": map[string]interface{}{"type": "string", "description": "搜索关键词，如 RCE、SQL注入、Apache"},
				"limit":   map[string]interface{}{"type": "integer", "description": "返回数量，默认 20"},
			},
		},
	},
	{
		Name:        "poc_scan",
		Description: "使用指定 POC 对目标进行漏洞扫描",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"target":   map[string]interface{}{"type": "string", "description": "目标 URL 或 IP"},
				"poc_ids":  map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "integer"}, "description": "POC ID 列表"},
				"tags":     map[string]interface{}{"type": "string", "description": "按标签筛选 POC，如 rce、sqli；未提供 poc_ids 时会自动解析为 POC 列表"},
				"severity": map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "严重级别过滤，如 [\"critical\",\"high\"]"},
			},
			"required": []string{"target"},
		},
	},
	{
		Name:        "poc_test",
		Description: "测试自定义 POC（Nuclei YAML 格式）对目标的有效性",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"target":       map[string]interface{}{"type": "string", "description": "单个目标 URL（兼容旧调用）"},
				"targets":      map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "目标 URL 列表，推荐使用"},
				"yaml_content": map[string]interface{}{"type": "string", "description": "Nuclei YAML 格式的 POC 内容"},
				"rate_limit":   map[string]interface{}{"type": "integer", "description": "可选速率限制"},
			},
			"required": []string{"yaml_content"},
		},
	},
	// ===== 搜索引擎 =====
	{
		Name:        "fofa_search",
		Description: "使用 FOFA 搜索引擎查询目标资产，支持分页、字段控制和 full/full_search 高级查询",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"query":       map[string]interface{}{"type": "string", "description": "FOFA 查询语句，如 domain=\"example.com\""},
				"size":        map[string]interface{}{"type": "integer", "description": "每页返回数量，默认 100"},
				"page":        map[string]interface{}{"type": "integer", "description": "页码，默认 1"},
				"full":        map[string]interface{}{"type": "boolean", "description": "是否启用全量导出"},
				"full_search": map[string]interface{}{"type": "boolean", "description": "是否搜索全量历史数据"},
				"fields":      map[string]interface{}{"type": "string", "description": "返回字段列表，逗号分隔"},
			},
			"required": []string{"query"},
		},
	},
	{
		Name:        "hunter_search",
		Description: "使用鹰图（Hunter）搜索引擎查询目标资产",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"query":     map[string]interface{}{"type": "string", "description": "Hunter 查询语句"},
				"page":      map[string]interface{}{"type": "integer", "description": "页码，默认 1"},
				"page_size": map[string]interface{}{"type": "integer", "description": "每页数量，默认 50"},
			},
			"required": []string{"query"},
		},
	},
	{
		Name:        "quark_search",
		Description: "使用 360 Quark 搜索引擎查询目标资产",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"query": map[string]interface{}{"type": "string", "description": "Quark 查询语句"},
				"page":  map[string]interface{}{"type": "integer", "description": "页码，默认 1"},
				"size":  map[string]interface{}{"type": "integer", "description": "返回结果数量，默认 50"},
			},
			"required": []string{"query"},
		},
	},
	{
		Name:        "quake_search",
		Description: "兼容旧名称的 Quark 搜索引擎查询工具，建议优先使用 quark_search",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"query": map[string]interface{}{"type": "string", "description": "Quark 查询语句"},
				"page":  map[string]interface{}{"type": "integer", "description": "页码，默认 1"},
				"size":  map[string]interface{}{"type": "integer", "description": "返回结果数量，默认 50"},
			},
			"required": []string{"query"},
		},
	},
	// ===== 小程序&APP收集 =====
	{
		Name:        "app_collect",
		Description: "收集目标公司的 APP、小程序、快应用信息",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"keyword":      map[string]interface{}{"type": "string", "description": "企业名称或搜索关键词，推荐使用此字段"},
				"company_name": map[string]interface{}{"type": "string", "description": "企业名称，兼容旧调用"},
				"sources": map[string]interface{}{
					"type":        "array",
					"items":       map[string]interface{}{"type": "string"},
					"description": "数据源列表，可选值 xiaolanben/miit；当前均映射到工信部备案查询",
				},
				"product_types": map[string]interface{}{
					"type":        "array",
					"items":       map[string]interface{}{"type": "string"},
					"description": "产品类型列表，可选值 app/miniapp/quickapp",
				},
			},
			"required": []string{},
		},
	},
	{
		Name:        "shodan_search",
		Description: "使用 Shodan 搜索引擎查询目标资产",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"query": map[string]interface{}{"type": "string", "description": "Shodan 查询语句"},
				"limit": map[string]interface{}{"type": "integer", "description": "返回结果数量，默认 50"},
			},
			"required": []string{"query"},
		},
	},
	// ===== GitHub 泄露扫描 =====
	{
		Name:        "github_leak_scan",
		Description: "扫描 GitHub 上的代码泄露，发现 API Key、密码、内网地址等敏感信息",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"keyword":               map[string]interface{}{"type": "string", "description": "单个关键词，兼容旧调用，如公司名、域名"},
				"keywords":              map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "关键词列表，推荐使用"},
				"domain":                map[string]interface{}{"type": "string", "description": "目标主域名"},
				"organization":          map[string]interface{}{"type": "string", "description": "目标 GitHub 组织名"},
				"max_results":           map[string]interface{}{"type": "integer", "description": "最大结果数，默认 100"},
				"include_private":       map[string]interface{}{"type": "boolean", "description": "是否包含私有仓库，默认 false"},
				"search_mode":           map[string]interface{}{"type": "string", "description": "搜索模式：custom 或 system，默认 custom"},
				"file_types":            map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "可选文件类型过滤"},
				"wait_timeout_seconds":  map[string]interface{}{"type": "integer", "description": "等待任务完成的最长秒数，默认 180"},
				"poll_interval_seconds": map[string]interface{}{"type": "integer", "description": "轮询间隔秒数，默认 2"},
			},
			"required": []string{},
		},
	},
	// ===== 子公司查询 =====
	{
		Name:        "subsidiary_query",
		Description: "查询企业的子公司、关联公司信息，用于资产扩展",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"company_name":      map[string]interface{}{"type": "string", "description": "单个企业名称，兼容旧调用"},
				"company_names":     map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "企业名称列表"},
				"min_holding_ratio": map[string]interface{}{"type": "number", "description": "最小持股比例，默认 50"},
				"sources":           map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "数据源列表，可选 tianyancha/aiqicha/riskbird"},
			},
			"required": []string{},
		},
	},
	// ===== 密码爆破 =====
	{
		Name:        "brute_force",
		Description: "对目标服务进行密码爆破，支持 SSH(22)、FTP(21)、RDP(3389)、SMB(445)、MySQL(3306)、MSSQL(1433)、PostgreSQL(5432)、Oracle(1521)、Redis(6379)、MongoDB(27017)、Memcached(11211)、Elasticsearch(9200)、SMTP(25)、POP3(110)、IMAP(143)、Telnet(23)、VNC(5900)、WinRM(5985)、LDAP(389)、Docker(2375) 等协议",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"target":    map[string]interface{}{"type": "string", "description": "单个目标，支持 host 或 host:port，兼容旧调用"},
				"targets":   map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "目标列表，推荐使用"},
				"service":   map[string]interface{}{"type": "string", "description": "单个服务类型，兼容旧调用"},
				"services":  map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "服务类型列表，如 ssh/mysql/redis"},
				"port":      map[string]interface{}{"type": "integer", "description": "兼容旧调用的单端口参数；更推荐直接在 target 中使用 host:port"},
				"usernames": map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "用户名列表，不填则使用内置常用用户名"},
				"passwords": map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "密码列表，不填则使用内置字典"},
				"threads":   map[string]interface{}{"type": "integer", "description": "并发线程数，默认 4"},
				"timeout":   map[string]interface{}{"type": "integer", "description": "超时时间（秒），默认 10"},
			},
			"required": []string{},
		},
	},
	{
		Name:        "get_brute_force_services",
		Description: "获取密码爆破当前支持的服务列表和字典可用状态",
		InputSchema: map[string]interface{}{
			"type":       "object",
			"properties": map[string]interface{}{},
		},
	},
	// ===== Swagger 测试 =====
	{
		Name:        "swagger_import",
		Description: "导入 Swagger/OpenAPI 文档，解析接口列表用于后续测试",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"swagger_url":  map[string]interface{}{"type": "string", "description": "Swagger/OpenAPI 文档 URL，推荐使用"},
				"url":          map[string]interface{}{"type": "string", "description": "兼容旧调用的 URL 字段"},
				"project_name": map[string]interface{}{"type": "string", "description": "项目名；旧的 name 会映射到这里"},
				"name":         map[string]interface{}{"type": "string", "description": "兼容旧调用的项目名字段"},
				"base_url":     map[string]interface{}{"type": "string", "description": "接口基础 URL，可选"},
				"auto_test":    map[string]interface{}{"type": "boolean", "description": "导入后是否立刻自动测试"},
				"thread_count": map[string]interface{}{"type": "integer", "description": "自动测试并发数"},
				"timeout":      map[string]interface{}{"type": "integer", "description": "自动测试超时（秒）"},
				"content":      map[string]interface{}{"type": "string", "description": "当前 MCP 封装暂不支持直接传内容，请改用 swagger_url/url"},
			},
		},
	},
	{
		Name:        "swagger_auto_test",
		Description: "对已导入的 Swagger 接口进行自动化测试，发现未授权访问、参数注入等漏洞",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"collection_id": map[string]interface{}{"type": "integer", "description": "Swagger 集合 ID"},
				"base_url":      map[string]interface{}{"type": "string", "description": "接口基础 URL"},
			},
			"required": []string{"collection_id"},
		},
	},
	// ===== 文件泄露增强 =====
	{
		Name:        "file_leak_ai_fuzz",
		Description: "使用 AI 智能生成 Fuzz 路径，基于目标特征生成定制化的路径字典",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"url":         map[string]interface{}{"type": "string", "description": "目标 URL"},
				"fingerprint": map[string]interface{}{"type": "string", "description": "目标指纹信息，如 WordPress、Spring Boot"},
			},
			"required": []string{"url"},
		},
	},
	// ===== 指纹结果查询 =====
	{
		Name:        "get_fingerprint_results",
		Description: "获取历史指纹扫描结果列表",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"task_id":   map[string]interface{}{"type": "string", "description": "按任务 ID 过滤"},
				"page":      map[string]interface{}{"type": "integer", "description": "页码，默认 1"},
				"page_size": map[string]interface{}{"type": "integer", "description": "每页数量，默认 20"},
			},
		},
	},
	// ===== 文件泄露增强（新增）=====
	{
		Name:        "file_leak_replay",
		Description: "重放文件泄露扫描中发现的请求（用于验证和调试）",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"task_id":     map[string]interface{}{"type": "string", "description": "任务 ID"},
				"request_raw": map[string]interface{}{"type": "string", "description": "原始 HTTP 请求，推荐字段"},
				"raw_request": map[string]interface{}{"type": "string", "description": "兼容旧调用的原始 HTTP 请求字段"},
				"default_url": map[string]interface{}{"type": "string", "description": "默认请求 URL，可选"},
				"timeout_ms":  map[string]interface{}{"type": "integer", "description": "重放超时（毫秒）"},
				"save":        map[string]interface{}{"type": "boolean", "description": "是否将结果保存回任务历史"},
			},
			"required": []string{"task_id", "request_raw"},
		},
	},
	// ===== POC 任务管理（新增）=====
	{
		Name:        "submit_poc_task",
		Description: "提交 POC 扫描任务（异步执行，支持大批量目标）",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"target":                map[string]interface{}{"type": "string", "description": "单个目标，兼容旧调用"},
				"targets":               map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "目标列表"},
				"poc_ids":               map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "integer"}, "description": "POC ID 列表"},
				"tags":                  map[string]interface{}{"type": "string", "description": "按标签筛选 POC；未提供 poc_ids 时会自动解析"},
				"severity":              map[string]interface{}{"type": "string", "description": "严重级别过滤"},
				"nuclei_tool_name":      map[string]interface{}{"type": "string", "description": "可选的 nuclei 工具名称"},
				"wait_timeout_seconds":  map[string]interface{}{"type": "integer", "description": "等待任务完成的最长秒数，默认 180"},
				"poll_interval_seconds": map[string]interface{}{"type": "integer", "description": "轮询间隔秒数，默认 2"},
			},
			"required": []string{},
		},
	},
	{
		Name:        "create_poc",
		Description: "将 Nuclei YAML 格式的 POC 保存到数据库，供后续扫描使用。AI 生成 POC 后可直接调用此工具入库。",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"name":        map[string]interface{}{"type": "string", "description": "POC 名称"},
				"poc_code":    map[string]interface{}{"type": "string", "description": "Nuclei YAML 格式的 POC 内容"},
				"severity":    map[string]interface{}{"type": "string", "enum": []string{"info", "low", "medium", "high", "critical"}, "description": "漏洞严重程度"},
				"description": map[string]interface{}{"type": "string", "description": "漏洞描述"},
				"tags":        map[string]interface{}{"type": "string", "description": "标签，逗号分隔"},
			},
			"required": []string{"name", "poc_code"},
		},
	},
}

// HandleMCP 处理 MCP JSON-RPC 请求（HTTP POST）
func (h *MCPHandler) HandleMCP(c *gin.Context) {
	var req MCPRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, MCPResponse{
			JSONRPC: "2.0",
			Error:   &MCPError{Code: -32700, Message: "Parse error: " + err.Error()},
		})
		return
	}
	resp := h.dispatch(req)
	c.JSON(http.StatusOK, resp)
}

// HandleMCPSSE 处理 MCP SSE 流
func (h *MCPHandler) HandleMCPSSE(c *gin.Context) {
	c.Header("Content-Type", "text/event-stream")
	c.Header("Cache-Control", "no-cache")
	c.Header("Connection", "keep-alive")
	c.Header("Access-Control-Allow-Origin", "*")

	initMsg := map[string]interface{}{
		"jsonrpc": "2.0",
		"method":  "notifications/initialized",
	}
	data, _ := json.Marshal(initMsg)
	fmt.Fprintf(c.Writer, "data: %s\n\n", data)
	c.Writer.Flush()

	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	clientGone := c.Request.Context().Done()
	for {
		select {
		case <-clientGone:
			return
		case <-ticker.C:
			fmt.Fprintf(c.Writer, ": ping\n\n")
			c.Writer.Flush()
		}
	}
}

// dispatch 分发 JSON-RPC 方法
func (h *MCPHandler) dispatch(req MCPRequest) MCPResponse {
	base := MCPResponse{JSONRPC: "2.0", ID: req.ID}
	switch req.Method {
	case "initialize":
		base.Result = map[string]interface{}{
			"protocolVersion": "2024-11-05",
			"capabilities":    map[string]interface{}{"tools": map[string]interface{}{}},
			"serverInfo":      map[string]interface{}{"name": "yokan-mcp-server", "version": "2.0.0"},
		}
	case "tools/list":
		base.Result = map[string]interface{}{"tools": mcpTools}
	case "tools/call":
		var params struct {
			Name      string                 `json:"name"`
			Arguments map[string]interface{} `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			base.Error = &MCPError{Code: -32602, Message: "Invalid params"}
			return base
		}
		result, err := h.callTool(params.Name, params.Arguments)
		if err != nil {
			base.Error = &MCPError{Code: -32000, Message: err.Error()}
			return base
		}
		base.Result = map[string]interface{}{
			"content": []map[string]interface{}{{"type": "text", "text": result}},
		}
	case "ping":
		base.Result = map[string]interface{}{}
	default:
		base.Error = &MCPError{Code: -32601, Message: "Method not found: " + req.Method}
	}
	return base
}

// callTool 执行工具调用
func (h *MCPHandler) callTool(name string, args map[string]interface{}) (string, error) {
	switch name {
	// 信息收集
	case "port_scan":
		return h.toolPortScan(args)
	case "subdomain_enum":
		return h.toolSubdomainEnum(args)
	case "url_check":
		return h.toolURLCheck(args)
	case "host_collision":
		return h.toolHostCollision(args)
	case "dns_resolve":
		return h.toolDNSResolve(args)
	// 指纹识别
	case "fingerprint_scan":
		return h.toolFingerprintScan(args)
	case "fingerprint_batch_scan":
		return h.toolFingerprintBatchScan(args)
	case "get_fingerprint_rules":
		return h.toolGetFingerprintRules(args)
	// 文件泄露
	case "file_leak_scan":
		return h.toolFileLeak(args)
	case "file_leak_quick_scan":
		return h.toolFileLeakQuick(args)
	// POC
	case "get_poc_list":
		return h.toolGetPOCList(args)
	case "poc_scan":
		return h.toolPOCScan(args)
	case "poc_test":
		return h.toolPOCTest(args)
	// 搜索引擎
	case "fofa_search":
		return h.toolFofaSearch(args)
	case "hunter_search":
		return h.toolHunterSearch(args)
	case "quark_search":
		return h.toolQuarkSearch(args)
	case "quake_search":
		return h.toolQuarkSearch(args)
	case "shodan_search":
		return h.toolShodanSearch(args)
	// GitHub 泄露
	case "github_leak_scan":
		return h.toolGitHubLeakScan(args)
	// 子公司查询
	case "subsidiary_query":
		return h.toolSubsidiaryQuery(args)
	// 小程序&APP收集
	case "app_collect":
		return h.toolAppCollect(args)
	// 密码爆破
	case "brute_force":
		return h.toolBruteForce(args)
	case "get_brute_force_services":
		return h.toolGetBruteForceServices(args)
	// Swagger 测试
	case "swagger_import":
		return h.toolSwaggerImport(args)
	case "swagger_auto_test":
		return h.toolSwaggerAutoTest(args)
	// 文件泄露增强
	case "file_leak_ai_fuzz":
		return h.toolFileLeakAIFuzz(args)
	// 指纹结果查询
	case "get_fingerprint_results":
		return h.toolGetFingerprintResults(args)
	// 文件泄露增强
	case "file_leak_replay":
		return h.toolFileLeakReplay(args)
	// POC 任务管理
	case "submit_poc_task":
		return h.toolSubmitPOCTask(args)
	case "create_poc":
		return h.toolCreatePOC(args)
	default:
		return "", fmt.Errorf("unknown tool: %s", name)
	}
}

func buildMCPPseudoTool(name string) *models.Tool {
	return &models.Tool{Name: name, Module: "mcp"}
}

func getStringValue(v interface{}) string {
	switch vv := v.(type) {
	case string:
		return strings.TrimSpace(vv)
	case float64:
		if vv == float64(int64(vv)) {
			return strconv.FormatInt(int64(vv), 10)
		}
		return strconv.FormatFloat(vv, 'f', -1, 64)
	case int:
		return strconv.Itoa(vv)
	case int64:
		return strconv.FormatInt(vv, 10)
	case uint:
		return strconv.FormatUint(uint64(vv), 10)
	case uint64:
		return strconv.FormatUint(vv, 10)
	default:
		return ""
	}
}

func getStringArg(args map[string]interface{}, keys ...string) string {
	for _, key := range keys {
		if value, ok := args[key]; ok {
			if s := getStringValue(value); s != "" {
				return s
			}
		}
	}
	return ""
}

func getIntArg(args map[string]interface{}, keys ...string) (int, bool) {
	for _, key := range keys {
		value, ok := args[key]
		if !ok {
			continue
		}
		switch vv := value.(type) {
		case float64:
			return int(vv), true
		case int:
			return vv, true
		case int64:
			return int(vv), true
		case string:
			parsed, err := strconv.Atoi(strings.TrimSpace(vv))
			if err == nil {
				return parsed, true
			}
		}
	}
	return 0, false
}

func getBoolArg(args map[string]interface{}, keys ...string) (bool, bool) {
	for _, key := range keys {
		value, ok := args[key]
		if !ok {
			continue
		}
		switch vv := value.(type) {
		case bool:
			return vv, true
		case string:
			parsed, err := strconv.ParseBool(strings.TrimSpace(vv))
			if err == nil {
				return parsed, true
			}
		}
	}
	return false, false
}

func getStringSliceArg(args map[string]interface{}, keys ...string) []string {
	var result []string
	for _, key := range keys {
		value, ok := args[key]
		if !ok {
			continue
		}
		switch vv := value.(type) {
		case []interface{}:
			for _, item := range vv {
				if s := getStringValue(item); s != "" {
					result = append(result, s)
				}
			}
		case []string:
			for _, item := range vv {
				if s := strings.TrimSpace(item); s != "" {
					result = append(result, s)
				}
			}
		case string:
			for _, part := range strings.FieldsFunc(vv, func(r rune) bool {
				return r == ',' || r == '\n'
			}) {
				if s := strings.TrimSpace(part); s != "" {
					result = append(result, s)
				}
			}
		}
		if len(result) > 0 {
			return uniqueStrings(result)
		}
	}
	return nil
}

func uniqueStrings(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(items))
	result := make([]string, 0, len(items))
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		result = append(result, item)
	}
	return result
}

func uniqueUintIDs(items []uint) []uint {
	if len(items) == 0 {
		return nil
	}
	seen := make(map[uint]struct{}, len(items))
	result := make([]uint, 0, len(items))
	for _, item := range items {
		if item == 0 {
			continue
		}
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		result = append(result, item)
	}
	return result
}

func normalizeFileLeakMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "crawl":
		return "crawler"
	case "dict":
		return "smart_dict"
	default:
		return strings.ToLower(strings.TrimSpace(mode))
	}
}

func normalizeFileLeakModes(args map[string]interface{}) []string {
	modes := getStringSliceArg(args, "scan_modes")
	if len(modes) == 0 {
		if mode := getStringArg(args, "mode"); mode != "" {
			modes = []string{mode}
		}
	}
	if len(modes) == 0 {
		return []string{"smart_dict", "backup"}
	}
	normalized := make([]string, 0, len(modes))
	for _, mode := range modes {
		if normalizedMode := normalizeFileLeakMode(mode); normalizedMode != "" {
			normalized = append(normalized, normalizedMode)
		}
	}
	if len(normalized) == 0 {
		return []string{"smart_dict", "backup"}
	}
	return uniqueStrings(normalized)
}

func extractTaskID(resp map[string]interface{}) string {
	if taskID := getStringValue(resp["task_id"]); taskID != "" {
		return taskID
	}
	if data, ok := resp["data"].(map[string]interface{}); ok {
		if taskID := getStringValue(data["task_id"]); taskID != "" {
			return taskID
		}
	}
	return ""
}

func parseWaitConfig(args map[string]interface{}, defaultTimeoutSeconds int) (time.Duration, time.Duration) {
	timeout := time.Duration(defaultTimeoutSeconds) * time.Second
	interval := 2 * time.Second

	if value, ok := getIntArg(args, "wait_timeout_seconds"); ok && value > 0 {
		timeout = time.Duration(value) * time.Second
	}
	if value, ok := getIntArg(args, "poll_interval_seconds"); ok && value > 0 {
		interval = time.Duration(value) * time.Second
	}
	if interval < 500*time.Millisecond {
		interval = 500 * time.Millisecond
	}
	return timeout, interval
}

func formatExecutionResult(title string, result gin.H) (string, error) {
	if success, ok := result["success"].(bool); ok && !success {
		message := getStringValue(result["message"])
		if message == "" {
			message = title + "失败"
		}
		return "", fmt.Errorf("%s", message)
	}
	return formatResult(title, result), nil
}

func (h *MCPHandler) resolvePOCIDs(args map[string]interface{}) ([]uint, error) {
	var ids []uint

	for _, rawID := range getStringSliceArg(args, "poc_ids") {
		value, err := strconv.Atoi(rawID)
		if err == nil && value > 0 {
			ids = append(ids, uint(value))
		}
	}
	if len(ids) == 0 {
		if rawIDs, ok := args["poc_ids"].([]interface{}); ok {
			for _, rawID := range rawIDs {
				if value, ok := rawID.(float64); ok && int(value) > 0 {
					ids = append(ids, uint(value))
				}
			}
		}
	}
	ids = uniqueUintIDs(ids)
	if len(ids) > 0 {
		return ids, nil
	}

	tags := getStringSliceArg(args, "tags")
	if len(tags) == 0 {
		return nil, fmt.Errorf("poc_ids 或 tags 至少提供一个")
	}
	if h.DB == nil {
		return nil, fmt.Errorf("数据库未初始化，无法按 tags 解析 POC")
	}

	query := h.DB.Model(&models.PocYaml{})
	for index, tag := range tags {
		like := "%" + strings.ToLower(strings.TrimSpace(tag)) + "%"
		if index == 0 {
			query = query.Where("LOWER(tags) LIKE ?", like)
		} else {
			query = query.Or("LOWER(tags) LIKE ?", like)
		}
	}

	var pocs []models.PocYaml
	if err := query.Select("id").Find(&pocs).Error; err != nil {
		return nil, fmt.Errorf("按 tags 查询 POC 失败: %v", err)
	}
	for _, poc := range pocs {
		ids = append(ids, poc.ID)
	}
	ids = uniqueUintIDs(ids)
	if len(ids) == 0 {
		return nil, fmt.Errorf("未找到与 tags 匹配的 POC")
	}
	return ids, nil
}

func (h *MCPHandler) waitForGitHubLeakTask(taskID string, timeout, interval time.Duration) (gin.H, error) {
	deadline := time.Now().Add(timeout)
	for {
		taskDetail, err := h.callAPI("GET", "/github-leak/tasks/"+taskID, nil)
		if err != nil {
			return nil, err
		}

		status := strings.ToLower(getStringValue(taskDetail["status"]))
		switch status {
		case "completed":
			results, err := h.callAPI("GET", "/github-leak/tasks/"+taskID+"/results?page=1&page_size=200", nil)
			if err != nil {
				return nil, err
			}
			statistics, err := h.callAPI("GET", "/github-leak/tasks/"+taskID+"/statistics", nil)
			if err != nil {
				statistics = gin.H{"warning": err.Error()}
			}
			return gin.H{
				"success":    true,
				"task_id":    taskID,
				"status":     status,
				"task":       taskDetail,
				"results":    results,
				"statistics": statistics,
			}, nil
		case "failed", "cancelled", "stopped":
			return gin.H{
				"success": false,
				"task_id": taskID,
				"status":  status,
				"task":    taskDetail,
			}, nil
		}

		if time.Now().After(deadline) {
			return gin.H{
				"success":   false,
				"task_id":   taskID,
				"status":    status,
				"timed_out": true,
				"task":      taskDetail,
			}, nil
		}
		time.Sleep(interval)
	}
}

func (h *MCPHandler) waitForPOCTask(taskID string, timeout, interval time.Duration) (gin.H, error) {
	deadline := time.Now().Add(timeout)
	for {
		taskDetail, err := h.callAPI("GET", "/poc/tasks/"+taskID, nil)
		if err != nil {
			return nil, err
		}

		status := ""
		taskData := taskDetail["data"]
		if data, ok := taskData.(map[string]interface{}); ok {
			status = strings.ToLower(getStringValue(data["status"]))
		}

		switch status {
		case "completed":
			result, err := h.callAPI("GET", "/poc/tasks/"+taskID+"/result", nil)
			if err != nil {
				return nil, err
			}
			return gin.H{
				"success": true,
				"task_id": taskID,
				"status":  status,
				"task":    taskDetail,
				"result":  result,
			}, nil
		case "failed", "cancelled", "stopped":
			return gin.H{
				"success": false,
				"task_id": taskID,
				"status":  status,
				"task":    taskDetail,
			}, nil
		}

		if time.Now().After(deadline) {
			return gin.H{
				"success":   false,
				"task_id":   taskID,
				"status":    status,
				"timed_out": true,
				"task":      taskDetail,
			}, nil
		}
		time.Sleep(interval)
	}
}

// ===== 信息收集工具实现 =====

func (h *MCPHandler) toolPortScan(args map[string]interface{}) (string, error) {
	target, _ := args["target"].(string)
	if target == "" {
		return "", fmt.Errorf("target is required")
	}
	params := map[string]interface{}{
		"target": target,
	}
	if ports, ok := args["ports"].(string); ok && ports != "" {
		params["ports"] = ports
	}
	if threads, ok := args["threads"]; ok {
		params["threads"] = threads
	}
	if timeout, ok := args["timeout"]; ok {
		params["timeout"] = timeout
	}
	if preCheck, ok := args["pre_check"]; ok {
		params["pre_check"] = preCheck
	}
	return formatExecutionResult("端口扫描结果", executePortScanTool(h.DB, buildMCPPseudoTool("mcp_port_scan"), params))
}

func (h *MCPHandler) toolSubdomainEnum(args map[string]interface{}) (string, error) {
	domains, _ := args["domains"].(string)
	if domains == "" {
		domain, _ := args["domain"].(string)
		if domain != "" {
			domains = domain
		}
	}
	if strings.TrimSpace(domains) == "" {
		return "", fmt.Errorf("domain 或 domains is required")
	}
	params := map[string]interface{}{
		"domain": domains,
	}
	for _, key := range []string{
		"timeout", "threads", "use_brute", "use_js_crawl",
		"use_zone_transfer", "use_permutation", "filter_wildcard",
		"use_header_mining", "use_search_dorking",
	} {
		if value, ok := args[key]; ok {
			params[key] = value
		}
	}
	return formatExecutionResult("子域名收集结果", executeSubdomainTool(h.DB, buildMCPPseudoTool("mcp_subdomain_enum"), params))
}

func (h *MCPHandler) toolURLCheck(args map[string]interface{}) (string, error) {
	urlsRaw, ok := args["urls"]
	if !ok {
		return "", fmt.Errorf("urls is required")
	}
	timeout := 10
	if t, ok := args["timeout"].(float64); ok {
		timeout = int(t)
	}
	result, err := h.callAPI("POST", "/info-gathering/url-check", map[string]interface{}{
		"urls": urlsRaw, "timeout": timeout,
	})
	if err != nil {
		return "", fmt.Errorf("URL 存活检测失败: %v", err)
	}
	return formatResult("URL 存活检测结果", result), nil
}

func (h *MCPHandler) toolHostCollision(args map[string]interface{}) (string, error) {
	ip, _ := args["ip"].(string)
	if ip == "" {
		return "", fmt.Errorf("ip is required")
	}
	hosts := getStringSliceArg(args, "hosts")
	if len(hosts) == 0 {
		return "", fmt.Errorf("hosts is required")
	}

	protocol := strings.ToLower(getStringArg(args, "protocol"))
	if protocol == "" {
		protocol = "both"
	}
	timeoutSeconds := 5
	if value, ok := getIntArg(args, "timeout"); ok && value > 0 {
		timeoutSeconds = value
	}

	protocols := []string{"http", "https"}
	switch protocol {
	case "http":
		protocols = []string{"http"}
	case "https":
		protocols = []string{"https"}
	case "both":
	default:
		return "", fmt.Errorf("protocol must be one of http, https, both")
	}

	handler := NewHostCollisionHandler()
	results := make([]HostCollisionResult, 0, len(hosts)*len(protocols))
	successCount := 0
	for _, host := range hosts {
		for _, proto := range protocols {
			result := handler.checkCollision(proto, ip, host, time.Duration(timeoutSeconds)*time.Second)
			if result.Success {
				successCount++
			}
			results = append(results, result)
		}
	}

	return formatResult("Host 碰撞检测结果", gin.H{
		"success":       true,
		"ip":            ip,
		"protocol":      protocol,
		"timeout":       timeoutSeconds,
		"total":         len(results),
		"success_count": successCount,
		"fail_count":    len(results) - successCount,
		"results":       results,
	}), nil
}

// toolDNSResolve DNS 域名解析
func (h *MCPHandler) toolDNSResolve(args map[string]interface{}) (string, error) {
	var domains []string

	// 支持两种输入方式：单个域名或域名列表
	if domain, ok := args["domain"].(string); ok && domain != "" {
		domains = []string{domain}
	} else if domainList, ok := args["domains"].([]interface{}); ok && len(domainList) > 0 {
		for _, d := range domainList {
			if domainStr, ok := d.(string); ok && domainStr != "" {
				domains = append(domains, domainStr)
			}
		}
	}

	if len(domains) == 0 {
		return "", fmt.Errorf("domain 或 domains 参数必填")
	}

	// 构建请求参数
	body := map[string]interface{}{
		"input": strings.Join(domains, "\n"),
	}

	// 记录类型（可选）
	if recordTypes, ok := args["record_types"].([]interface{}); ok && len(recordTypes) > 0 {
		body["record_types"] = recordTypes
	}

	// 是否绕过 CDN（默认 true）
	bypassCDN := true
	if bypass, ok := args["bypass_cdn"].(bool); ok {
		bypassCDN = bypass
	}
	body["bypass_cdn"] = bypassCDN

	// 调用内部 API（使用工具执行接口）
	result, err := h.callAPI("POST", "/tools/execute", map[string]interface{}{
		"tool_name":  "域名解析",
		"parameters": body,
	})
	if err != nil {
		return "", fmt.Errorf("DNS 解析失败: %v", err)
	}

	return formatResult("DNS 解析结果", result), nil
}

// ===== 指纹识别工具实现 =====

func (h *MCPHandler) toolFingerprintScan(args map[string]interface{}) (string, error) {
	url, _ := args["url"].(string)
	if url == "" {
		return "", fmt.Errorf("url is required")
	}
	return formatExecutionResult("指纹识别结果", executeFingerprintTool(h.DB, buildMCPPseudoTool("mcp_fingerprint_scan"), map[string]interface{}{"url": url}))
}

func (h *MCPHandler) toolFingerprintBatchScan(args map[string]interface{}) (string, error) {
	urls := getStringSliceArg(args, "urls")
	if len(urls) == 0 {
		return "", fmt.Errorf("urls is required")
	}
	params := map[string]interface{}{"urls": urls}
	if concurrency, ok := args["concurrency"]; ok {
		params["concurrency"] = concurrency
	}
	if timeout, ok := args["timeout"]; ok {
		params["timeout"] = timeout
	}
	if scanMode, ok := args["scan_mode"]; ok {
		params["scan_mode"] = scanMode
	}
	return formatExecutionResult("批量指纹识别结果", executeFingerprintTool(h.DB, buildMCPPseudoTool("mcp_fingerprint_batch_scan"), params))
}

func (h *MCPHandler) toolGetFingerprintRules(args map[string]interface{}) (string, error) {
	keyword, _ := args["keyword"].(string)
	limit := 20
	if l, ok := args["limit"].(float64); ok {
		limit = int(l)
	}
	params := fmt.Sprintf("?limit=%d", limit)
	if keyword != "" {
		params += "&search=" + url.QueryEscape(keyword)
	}
	result, err := h.callAPI("GET", "/fingerprint/rules"+params, nil)
	if err != nil {
		return "", fmt.Errorf("获取指纹规则失败: %v", err)
	}
	return formatResult("指纹规则列表", result), nil
}

// ===== 文件泄露工具实现 =====

func (h *MCPHandler) toolFileLeak(args map[string]interface{}) (string, error) {
	targetURL, _ := args["url"].(string)
	if targetURL == "" {
		return "", fmt.Errorf("url is required")
	}
	params := map[string]interface{}{
		"urls":         []string{targetURL},
		"scan_modes":   normalizeFileLeakModes(args),
		"verify_files": true,
	}
	if concurrency, ok := args["concurrency"]; ok {
		params["concurrency"] = concurrency
	}
	if timeout, ok := args["timeout"]; ok {
		params["timeout"] = timeout
	}
	if verifyFiles, ok := args["verify_files"]; ok {
		params["verify_files"] = verifyFiles
	}
	return formatExecutionResult("文件泄露扫描结果", executeFileLeakTool(h.DB, buildMCPPseudoTool("mcp_file_leak_scan"), params))
}

func (h *MCPHandler) toolFileLeakQuick(args map[string]interface{}) (string, error) {
	targetURL, _ := args["url"].(string)
	if targetURL == "" {
		return "", fmt.Errorf("url is required")
	}
	body := map[string]interface{}{"url": targetURL}
	if cat, ok := args["dict_category"].(string); ok && cat != "" {
		body["dict_category"] = cat
	}
	result, err := h.callAPI("POST", "/file-leak/quick-scan", body)
	if err != nil {
		return "", fmt.Errorf("快速文件泄露扫描失败: %v", err)
	}
	return formatResult("快速文件泄露扫描结果", result), nil
}

// ===== POC 工具实现 =====

func (h *MCPHandler) toolGetPOCList(args map[string]interface{}) (string, error) {
	keyword, _ := args["keyword"].(string)
	limit := 20
	if l, ok := args["limit"].(float64); ok {
		limit = int(l)
	}
	params := fmt.Sprintf("?limit=%d&page=1", limit)
	if keyword != "" {
		params += "&search=" + url.QueryEscape(keyword)
	}
	result, err := h.callAPI("GET", "/poc/list"+params, nil)
	if err != nil {
		return "", fmt.Errorf("获取 POC 列表失败: %v", err)
	}
	return formatResult("POC 列表", result), nil
}

func (h *MCPHandler) toolPOCScan(args map[string]interface{}) (string, error) {
	target, _ := args["target"].(string)
	if target == "" {
		return "", fmt.Errorf("target is required")
	}
	pocIDs, err := h.resolvePOCIDs(args)
	if err != nil {
		return "", err
	}
	body := map[string]interface{}{
		"target":  target,
		"poc_ids": pocIDs,
	}
	if severity := getStringSliceArg(args, "severity"); len(severity) > 0 {
		body["severity"] = severity
	}
	result, err := h.callAPI("POST", "/poc/execute-scan", body)
	if err != nil {
		return "", fmt.Errorf("POC 扫描失败: %v", err)
	}
	return formatResult("POC 扫描结果", result), nil
}

func (h *MCPHandler) toolPOCTest(args map[string]interface{}) (string, error) {
	targets := getStringSliceArg(args, "targets")
	if len(targets) == 0 {
		if target := getStringArg(args, "target"); target != "" {
			targets = []string{target}
		}
	}
	yamlContent := getStringArg(args, "yaml_content")
	if len(targets) == 0 || yamlContent == "" {
		return "", fmt.Errorf("target 或 targets 以及 yaml_content 为必填")
	}
	body := map[string]interface{}{
		"targets":     targets,
		"poc_content": yamlContent,
	}
	if rateLimit, ok := getIntArg(args, "rate_limit"); ok && rateLimit > 0 {
		body["scan_params"] = map[string]interface{}{"rateLimit": rateLimit}
	}
	result, err := h.callAPI("POST", "/poc/test", body)
	if err != nil {
		return "", fmt.Errorf("POC 测试失败: %v", err)
	}
	return formatResult("POC 测试结果", result), nil
}

// ===== 搜索引擎工具实现 =====

func (h *MCPHandler) toolFofaSearch(args map[string]interface{}) (string, error) {
	query, _ := args["query"].(string)
	if query == "" {
		return "", fmt.Errorf("query is required")
	}
	body := map[string]interface{}{"query": query}
	if size, ok := args["size"]; ok {
		body["size"] = size
	}
	if page, ok := args["page"]; ok {
		body["page"] = page
	}
	if full, ok := args["full"]; ok {
		body["full"] = full
	}
	if fullSearch, ok := args["full_search"]; ok {
		body["full_search"] = fullSearch
	}
	if fields, ok := args["fields"].(string); ok && fields != "" {
		body["fields"] = fields
	}
	result, err := h.callAPI("POST", "/search-engines/fofa", body)
	if err != nil {
		return "", fmt.Errorf("FOFA 搜索失败: %v", err)
	}
	return formatResult("FOFA 搜索结果", result), nil
}

func (h *MCPHandler) toolHunterSearch(args map[string]interface{}) (string, error) {
	query, _ := args["query"].(string)
	if query == "" {
		return "", fmt.Errorf("query is required")
	}
	body := map[string]interface{}{"query": query}
	if page, ok := args["page"]; ok {
		body["page"] = page
	}
	if pageSize, ok := args["page_size"]; ok {
		body["page_size"] = pageSize
	}
	result, err := h.callAPI("POST", "/search-engines/hunter", body)
	if err != nil {
		return "", fmt.Errorf("Hunter 搜索失败: %v", err)
	}
	return formatResult("Hunter 搜索结果", result), nil
}

func (h *MCPHandler) toolQuarkSearch(args map[string]interface{}) (string, error) {
	query, _ := args["query"].(string)
	if query == "" {
		return "", fmt.Errorf("query is required")
	}
	body := map[string]interface{}{"query": query}
	if size, ok := args["size"]; ok {
		body["size"] = size
	}
	if page, ok := args["page"]; ok {
		body["page"] = page
	}
	result, err := h.callAPI("POST", "/search-engines/quark", body)
	if err != nil {
		return "", fmt.Errorf("Quark 搜索失败: %v", err)
	}
	return formatResult("Quark 搜索结果", result), nil
}

func (h *MCPHandler) toolShodanSearch(args map[string]interface{}) (string, error) {
	query, _ := args["query"].(string)
	if query == "" {
		return "", fmt.Errorf("query is required")
	}
	body := map[string]interface{}{"query": query}
	if limit, ok := args["limit"]; ok {
		body["limit"] = limit
	}
	result, err := h.callAPI("POST", "/search-engines/shodan", body)
	if err != nil {
		return "", fmt.Errorf("Shodan 搜索失败: %v", err)
	}
	return formatResult("Shodan 搜索结果", result), nil
}

// ===== GitHub 泄露扫描实现 =====

func (h *MCPHandler) toolGitHubLeakScan(args map[string]interface{}) (string, error) {
	keywords := getStringSliceArg(args, "keywords")
	if len(keywords) == 0 {
		if keyword := getStringArg(args, "keyword"); keyword != "" {
			keywords = []string{keyword}
		}
	}
	domain := getStringArg(args, "domain")
	organization := getStringArg(args, "organization")
	if len(keywords) == 0 && domain == "" && organization == "" {
		return "", fmt.Errorf("keyword、keywords、domain、organization 至少提供一个")
	}

	taskName := "MCP GitHub Leak Scan"
	if len(keywords) > 0 {
		taskName += " - " + keywords[0]
	} else if domain != "" {
		taskName += " - " + domain
	} else {
		taskName += " - " + organization
	}

	body := map[string]interface{}{
		"name":         taskName,
		"keywords":     keywords,
		"domain":       domain,
		"organization": organization,
		"search_mode":  "custom",
	}
	if maxResults, ok := getIntArg(args, "max_results"); ok && maxResults > 0 {
		body["max_results"] = maxResults
	}
	if includePrivate, ok := getBoolArg(args, "include_private"); ok {
		body["include_private"] = includePrivate
	}
	if searchMode := getStringArg(args, "search_mode"); searchMode != "" {
		body["search_mode"] = searchMode
	}
	if fileTypes := getStringSliceArg(args, "file_types"); len(fileTypes) > 0 {
		body["file_types"] = fileTypes
	}

	result, err := h.callAPI("POST", "/github-leak/scan", body)
	if err != nil {
		return "", fmt.Errorf("GitHub 泄露扫描失败: %v", err)
	}
	taskID := extractTaskID(result)
	if taskID == "" {
		return "", fmt.Errorf("GitHub 泄露扫描任务返回中缺少 task_id")
	}

	waitTimeout, pollInterval := parseWaitConfig(args, 180)
	waited, err := h.waitForGitHubLeakTask(taskID, waitTimeout, pollInterval)
	if err != nil {
		return "", fmt.Errorf("GitHub 泄露扫描等待结果失败: %v", err)
	}
	waited["submission"] = result
	return formatResult("GitHub 泄露扫描结果", waited), nil
}

// ===== 子公司查询实现 =====

func (h *MCPHandler) toolSubsidiaryQuery(args map[string]interface{}) (string, error) {
	params := map[string]interface{}{}
	if companyName := getStringArg(args, "company_name"); companyName != "" {
		params["company_name"] = companyName
	}
	if companyNames := getStringSliceArg(args, "company_names"); len(companyNames) > 0 {
		params["company_names"] = companyNames
	}
	if len(params) == 0 {
		return "", fmt.Errorf("company_name 或 company_names is required")
	}
	if minRatio, ok := args["min_holding_ratio"]; ok {
		params["min_holding_ratio"] = minRatio
	}
	if sources := getStringSliceArg(args, "sources"); len(sources) > 0 {
		params["sources"] = sources
	}
	return formatExecutionResult("子公司查询结果", executeSubsidiaryTool(h.DB, buildMCPPseudoTool("mcp_subsidiary_query"), params))
}

// ===== 小程序&APP收集实现 =====

func (h *MCPHandler) toolAppCollect(args map[string]interface{}) (string, error) {
	keyword, _ := args["keyword"].(string)
	if keyword == "" {
		keyword, _ = args["company_name"].(string)
	}
	if strings.TrimSpace(keyword) == "" {
		return "", fmt.Errorf("keyword or company_name is required")
	}

	body := map[string]interface{}{
		"keyword": strings.TrimSpace(keyword),
	}

	if sources := getStringSliceArg(args, "sources"); len(sources) > 0 {
		body["sources"] = sources
	}
	if productTypes := getStringSliceArg(args, "product_types"); len(productTypes) > 0 {
		body["product_types"] = productTypes
	}

	result, err := h.callAPI("POST", "/app-collector/quick-search", body)
	if err != nil {
		return "", fmt.Errorf("APP/小程序/快应用收集失败: %v", err)
	}
	return formatResult("APP/小程序/快应用收集结果", result), nil
}

// callAPI 调用 Yokan 内部 API（绕过 JWT 认证，使用内部调用标识）
func (h *MCPHandler) callAPI(method, path string, body interface{}) (map[string]interface{}, error) {
	var bodyReader *strings.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		bodyReader = strings.NewReader(string(data))
	} else {
		bodyReader = strings.NewReader("")
	}

	port := os.Getenv("PORT")
	if port == "" {
		port = os.Getenv("SERVER_PORT")
	}
	if port == "" {
		port = "8080"
	}
	apiURL := "http://localhost:" + port + "/api/v1" + path
	req, err := http.NewRequest(method, apiURL, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("创建请求失败: %v", err)
	}
	// Intentionally bypasses global proxy policy: this is a local loopback call into the same backend.
	req.Header.Set("Content-Type", "application/json")
	// X-Internal-Call 头会被 AuthMiddleware 识别，绕过 JWT 认证
	req.Header.Set("X-Internal-Call", "mcp-server")

	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("请求失败 [%s %s]: %v", method, apiURL, err)
	}
	defer resp.Body.Close()

	var result map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("解析响应失败 (HTTP %d): %v", resp.StatusCode, err)
	}
	if resp.StatusCode >= 400 {
		msg := "API 调用失败"
		if m, ok := result["message"].(string); ok {
			msg = m
		}
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, msg)
	}
	return result, nil
}

// toolBruteForce 密码爆破
func (h *MCPHandler) toolBruteForce(args map[string]interface{}) (string, error) {
	params := map[string]interface{}{}
	if target := getStringArg(args, "target"); target != "" {
		if port, ok := getIntArg(args, "port"); ok && port > 0 && !strings.Contains(target, ":") {
			target = fmt.Sprintf("%s:%d", target, port)
		}
		params["input"] = target
	}
	if targets := getStringSliceArg(args, "targets"); len(targets) > 0 {
		params["targets"] = targets
	}
	if len(params) == 0 {
		return "", fmt.Errorf("target 或 targets 参数必填")
	}

	if service := getStringArg(args, "service"); service != "" {
		params["services"] = []string{service}
	}
	if services := getStringSliceArg(args, "services"); len(services) > 0 {
		params["services"] = services
	}
	if _, ok := params["services"]; !ok {
		return "", fmt.Errorf("service 或 services 参数必填")
	}
	for _, key := range []string{"usernames", "passwords", "threads", "timeout", "cmd_exec"} {
		if value, ok := args[key]; ok {
			params[key] = value
		}
	}
	return formatExecutionResult("密码爆破结果", executeBruteForceTool(h.DB, buildMCPPseudoTool("mcp_brute_force"), params))
}

// toolGetBruteForceServices 获取支持的爆破服务列表
func (h *MCPHandler) toolGetBruteForceServices(args map[string]interface{}) (string, error) {
	result, err := h.callAPI("GET", "/brute-force/services", nil)
	if err != nil {
		return "", fmt.Errorf("获取爆破服务列表失败: %v", err)
	}
	return formatResult("支持的爆破服务", result), nil
}

// toolSwaggerImport 导入 Swagger 文档
func (h *MCPHandler) toolSwaggerImport(args map[string]interface{}) (string, error) {
	swaggerURL := getStringArg(args, "swagger_url", "url")
	if swaggerURL == "" {
		return "", fmt.Errorf("swagger_url 或 url 参数必填")
	}
	if getStringArg(args, "content") != "" {
		return "", fmt.Errorf("swagger_import 当前仅支持 url/swagger_url 导入，不支持直接传 content")
	}

	body := map[string]interface{}{
		"swagger_url": swaggerURL,
	}
	if baseURL := getStringArg(args, "base_url"); baseURL != "" {
		body["base_url"] = baseURL
	}
	if projectName := getStringArg(args, "project_name", "name"); projectName != "" {
		body["project_name"] = projectName
	}
	if autoTest, ok := getBoolArg(args, "auto_test"); ok {
		body["auto_test"] = autoTest
	}
	if threadCount, ok := getIntArg(args, "thread_count"); ok && threadCount > 0 {
		body["thread_count"] = threadCount
	}
	if timeout, ok := getIntArg(args, "timeout"); ok && timeout > 0 {
		body["timeout"] = timeout
	}
	result, err := h.callAPI("POST", "/info-gathering/swagger/import", body)
	if err != nil {
		return "", err
	}
	return formatResult("Swagger 导入结果", result), nil
}

// toolSwaggerAutoTest Swagger 自动测试
func (h *MCPHandler) toolSwaggerAutoTest(args map[string]interface{}) (string, error) {
	body := map[string]interface{}{}
	if id, ok := args["collection_id"]; ok {
		body["collection_id"] = id
	}
	if baseURL, ok := args["base_url"].(string); ok {
		body["base_url"] = baseURL
	}
	result, err := h.callAPI("POST", "/info-gathering/swagger/auto-test", body)
	if err != nil {
		return "", err
	}
	return formatResult("Swagger 自动测试结果", result), nil
}

// toolFileLeakAIFuzz AI 智能 Fuzz 路径生成
func (h *MCPHandler) toolFileLeakAIFuzz(args map[string]interface{}) (string, error) {
	url, ok := args["url"].(string)
	if !ok || url == "" {
		return "", fmt.Errorf("url 参数必填")
	}
	body := map[string]interface{}{"url": url}
	if fp, ok := args["fingerprint"].(string); ok {
		body["fingerprint"] = fp
	}
	result, err := h.callAPI("POST", "/file-leak/ai-fuzz", body)
	if err != nil {
		return "", err
	}
	return formatResult("AI Fuzz 路径生成结果", result), nil
}

// toolGetFingerprintResults 获取指纹扫描结果
func (h *MCPHandler) toolGetFingerprintResults(args map[string]interface{}) (string, error) {
	path := "/fingerprint/results"
	params := []string{}
	if taskID, ok := args["task_id"].(string); ok && taskID != "" {
		params = append(params, "task_id="+taskID)
	}
	page := 1
	if v, ok := args["page"].(float64); ok && int(v) > 0 {
		page = int(v)
	}
	pageSize := 20
	if v, ok := args["page_size"].(float64); ok && int(v) > 0 {
		pageSize = int(v)
	}
	params = append(params, fmt.Sprintf("page=%d", page))
	params = append(params, fmt.Sprintf("page_size=%d", pageSize))
	if len(params) > 0 {
		path += "?" + params[0]
		for _, p := range params[1:] {
			path += "&" + p
		}
	}
	result, err := h.callAPI("GET", path, nil)
	if err != nil {
		return "", err
	}
	return formatResult("指纹扫描结果", result), nil
}

// ===== 文件泄露增强实现 =====

// toolFileLeakReplay 重放文件泄露请求
func (h *MCPHandler) toolFileLeakReplay(args map[string]interface{}) (string, error) {
	taskIDStr := getStringArg(args, "task_id")
	if taskIDStr == "" {
		return "", fmt.Errorf("task_id 参数必填")
	}
	taskID, err := strconv.Atoi(taskIDStr)
	if err != nil || taskID <= 0 {
		return "", fmt.Errorf("task_id 参数无效")
	}

	body := map[string]interface{}{
		"task_id": taskID,
	}
	if resultID, ok := args["result_id"].(float64); ok {
		body["result_id"] = int(resultID)
	}
	if rawRequest := getStringArg(args, "request_raw", "raw_request"); rawRequest != "" {
		body["request_raw"] = rawRequest
	}
	if defaultURL := getStringArg(args, "default_url"); defaultURL != "" {
		body["default_url"] = defaultURL
	}
	if timeoutMS, ok := getIntArg(args, "timeout_ms"); ok && timeoutMS > 0 {
		body["timeout_ms"] = timeoutMS
	}
	if save, ok := getBoolArg(args, "save"); ok {
		body["save"] = save
	}
	if _, ok := body["request_raw"]; !ok {
		return "", fmt.Errorf("request_raw 或 raw_request 参数必填")
	}

	result, err := h.callAPI("POST", "/file-leak/replay", body)
	if err != nil {
		return "", fmt.Errorf("重放请求失败: %v", err)
	}
	return formatResult("重放结果", result), nil
}

// ===== POC 任务管理实现 =====

// toolSubmitPOCTask 提交 POC 扫描任务
func (h *MCPHandler) toolSubmitPOCTask(args map[string]interface{}) (string, error) {
	targets := getStringSliceArg(args, "targets")
	if len(targets) == 0 {
		if target := getStringArg(args, "target"); target != "" {
			targets = []string{target}
		}
	}
	if len(targets) == 0 {
		return "", fmt.Errorf("target 或 targets 参数必填")
	}

	pocIDs, err := h.resolvePOCIDs(args)
	if err != nil {
		return "", err
	}

	waitTimeout, pollInterval := parseWaitConfig(args, 180)
	submissions := make([]gin.H, 0, len(targets))
	results := make([]gin.H, 0, len(targets))

	for _, target := range targets {
		body := map[string]interface{}{
			"target":  target,
			"poc_ids": pocIDs,
		}
		if severity := getStringArg(args, "severity"); severity != "" {
			body["severity"] = severity
		}
		if nucleiToolName := getStringArg(args, "nuclei_tool_name"); nucleiToolName != "" {
			body["nuclei_tool_name"] = nucleiToolName
		}

		submission, err := h.callAPI("POST", "/poc/tasks/submit", body)
		if err != nil {
			return "", fmt.Errorf("提交 POC 任务失败 [%s]: %v", target, err)
		}

		taskID := extractTaskID(submission)
		if taskID == "" {
			return "", fmt.Errorf("POC 任务提交成功但返回中缺少 task_id [%s]", target)
		}

		waited, err := h.waitForPOCTask(taskID, waitTimeout, pollInterval)
		if err != nil {
			return "", fmt.Errorf("等待 POC 任务结果失败 [%s]: %v", target, err)
		}

		submissions = append(submissions, gin.H{
			"target":     target,
			"submission": submission,
		})
		results = append(results, gin.H{
			"target": target,
			"task":   waited,
		})
	}

	return formatResult("POC 任务执行结果", gin.H{
		"success":       true,
		"target_count":  len(targets),
		"submissions":   submissions,
		"task_results":  results,
		"resolved_pocs": pocIDs,
	}), nil
}

// formatResult 格式化结果为可读文本
func formatResult(title string, data interface{}) string {
	jsonBytes, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return fmt.Sprintf("%s: %v", title, data)
	}
	return fmt.Sprintf("## %s\n\n```json\n%s\n```", title, string(jsonBytes))
}

// toolCreatePOC 将 AI 生成的 Nuclei YAML POC 保存到数据库
func (h *MCPHandler) toolCreatePOC(args map[string]interface{}) (string, error) {
	name, _ := args["name"].(string)
	pocCode, _ := args["poc_code"].(string)
	if name == "" || pocCode == "" {
		return "", fmt.Errorf("name 和 poc_code 为必填项")
	}
	body := map[string]interface{}{
		"name":     name,
		"poc_code": pocCode,
	}
	if v, ok := args["severity"].(string); ok && v != "" {
		body["severity"] = v
	}
	if v, ok := args["description"].(string); ok && v != "" {
		body["description"] = v
	}
	if v, ok := args["tags"].(string); ok && v != "" {
		body["tags"] = v
	}
	result, err := h.callAPI("POST", "/poc/create", body)
	if err != nil {
		return "", fmt.Errorf("创建 POC 失败: %v", err)
	}
	return formatResult("POC 创建结果", result), nil
}

// toolPOCCheckDuplicates 检查 POC 库中的重复项
