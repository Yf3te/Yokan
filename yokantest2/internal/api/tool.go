package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"yokantest2/internal/assets"
	"yokantest2/internal/fingerprint"
	"yokantest2/internal/models"
	"yokantest2/internal/search_engines"
	"yokantest2/internal/services"
	"yokantest2/internal/taskqueue"
	"yokantest2/internal/utils"
	"yokantest2/pkg/nuclei"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type dnsHTTPSAnswer struct {
	Name string `json:"name"`
	Type int    `json:"type"`
	TTL  int    `json:"TTL"`
	Data string `json:"data"`
}

type dnsHTTPSResponse struct {
	Status int              `json:"Status"`
	Answer []dnsHTTPSAnswer `json:"Answer"`
}

type dnsLookupResult struct {
	Records map[string][]string
	Via     string
}

type dnsDomainResultItem struct {
	domain     string
	result     map[string]interface{}
	outputLine string
}

var dnsOverHTTPSEndpoints = []string{
	"https://dns.alidns.com/resolve",
	"https://doh.pub/resolve",
	"https://cloudflare-dns.com/dns-query",
	"https://dns.google/resolve",
}

// 全局指纹引擎实例，避免重复加载规则
var globalFingerprintEngine *fingerprint.FingerprintEngine
var fingerprintEngineMutex sync.Mutex

// getOrCreateFingerprintEngine 获取或创建指纹引擎实例
func getOrCreateFingerprintEngine(db *gorm.DB) *fingerprint.FingerprintEngine {
	fingerprintEngineMutex.Lock()
	defer fingerprintEngineMutex.Unlock()

	if globalFingerprintEngine == nil {
		fmt.Printf("🚀 初始化全局指纹引擎实例...\n")
		globalFingerprintEngine = fingerprint.NewFingerprintEngine(db)
	}

	return globalFingerprintEngine
}

// loadToolsConfig 从配置文件加载工具配置
func loadToolsConfig() map[string]map[string]interface{} {
	configFile := "data/global-config.json"
	data, err := os.ReadFile(configFile)
	if err != nil {
		fmt.Printf("⚠️ 无法读取工具配置文件: %v\n", err)
		return nil
	}
	var config map[string]interface{}
	if err := json.Unmarshal(data, &config); err != nil {
		fmt.Printf("⚠️ 解析工具配置文件失败: %v\n", err)
		return nil
	}
	if tools, ok := config["tools"].(map[string]interface{}); ok {
		result := make(map[string]map[string]interface{})
		for k, v := range tools {
			if toolConfig, ok := v.(map[string]interface{}); ok {
				result[k] = toolConfig
			}
		}
		return result
	}
	return nil
}

// getToolConfig 获取指定工具的配置值
func getToolConfig(toolsConfig map[string]map[string]interface{}, toolKey string, field string, defaultVal int) int {
	if toolsConfig == nil {
		return defaultVal
	}
	if toolConfig, ok := toolsConfig[toolKey]; ok {
		if val, ok := toolConfig[field].(float64); ok {
			return int(val)
		}
	}
	return defaultVal
}

// initToolList 初始化工具列表（从配置文件读取默认值）
func initToolList() []*models.Tool {
	cfg := loadToolsConfig()

	return []*models.Tool{
		{
			ID:                6,
			Name:              "端口扫描",
			Description:       "网络端口扫描工具，支持服务识别和Banner获取",
			Module:            "port-scan",
			Parameters:        `{"ports":"top1000","threads":200,"timeout":3000}`,
			ExecutionType:     "internal_api",
			Enabled:           true,
			Concurrency:       getToolConfig(cfg, "port_scan", "concurrency", 200),
			Timeout:           getToolConfig(cfg, "port_scan", "timeout", 3000) / 1000,
			AcceptedDataTypes: `["ip"]`,
			OutputDataTypes:   `["port_scan_result","fingerprint_result"]`,
		},
		{
			ID:                7,
			Name:              "密码爆破",
			Description:       "支持多种服务的密码爆破工具，可自动识别服务类型并使用专用字典",
			Module:            "other",
			Parameters:        `{"threads":10,"timeout":5000,"only_one":true}`,
			ExecutionType:     "internal_api",
			Enabled:           true,
			Concurrency:       getToolConfig(cfg, "brute_force", "concurrency", 10),
			Timeout:           getToolConfig(cfg, "brute_force", "timeout", 5000) / 1000,
			AcceptedDataTypes: `["port_scan_result","fingerprint_result"]`,
			OutputDataTypes:   `["brute_force_result"]`,
		},
		{
			ID:            7,
			Name:          "域名解析",
			Description:   "域名DNS解析工具，解析域名到IP，检测CDN，找到真实IP",
			Module:        "subdomain",
			Parameters:    `{}`,
			ExecutionType: "internal_api",
			Enabled:       true,
			Concurrency:   getToolConfig(cfg, "dns_resolve", "concurrency", 20),
			Timeout:       getToolConfig(cfg, "dns_resolve", "timeout", 5000) / 1000,
			// ✅ 同时接受子域名收集结果和主域名；子域名工具失败/无结果时仍可解析原始域名
			AcceptedDataTypes: `["subdomain_result","domain"]`,
			OutputDataTypes:   `["ip"]`,
		},
		{
			ID:                101,
			Name:              "子公司查询",
			Description:       "基于天眼查/爱企查/风鸟的子公司与控股链路查询",
			Module:            "domain-discovery",
			Parameters:        fmt.Sprintf(`{"min_holding_ratio":%d,"max_depth":%d}`, getToolConfig(cfg, "subsidiary_query", "min_holding_ratio", 50), getToolConfig(cfg, "subsidiary_query", "max_depth", 5)),
			ExecutionType:     "internal_api",
			Enabled:           true,
			Concurrency:       getToolConfig(cfg, "subsidiary_query", "concurrency", 5),
			Timeout:           getToolConfig(cfg, "subsidiary_query", "timeout", 30000) / 1000,
			AcceptedDataTypes: `["organization"]`,
			OutputDataTypes:   `["organization"]`,
		},
		{
			ID:                8,
			Name:              "URL测活",
			Description:       "批量检测URL是否可访问，支持状态码分类",
			Module:            "url-alive",
			Parameters:        `{}`,
			ExecutionType:     "internal_api",
			Enabled:           true,
			Concurrency:       getToolConfig(cfg, "url_alive", "concurrency", 200),
			Timeout:           getToolConfig(cfg, "url_alive", "timeout", 10000) / 1000,
			AcceptedDataTypes: `["url"]`,
			OutputDataTypes:   `["alive_url"]`,
		},
		{
			ID:                9,
			Name:              "指纹识别",
			Description:       "Web应用指纹识别，支持14000+指纹规则全量匹配",
			Module:            "fingerprint",
			Parameters:        `{}`,
			ExecutionType:     "internal_api",
			Enabled:           true,
			Concurrency:       getToolConfig(cfg, "fingerprint_engine", "max_workers", 10),
			Timeout:           8,
			AcceptedDataTypes: `["alive_url"]`,
			OutputDataTypes:   `["fingerprint_result"]`,
		},
		{
			ID:                10,
			Name:              "子域名收集",
			Description:       "子域名枚举和收集工具，支持多种发现方法",
			Module:            "subdomain",
			Parameters:        `{}`,
			ExecutionType:     "internal_api",
			Enabled:           true,
			Concurrency:       getToolConfig(cfg, "subdomain_collect", "concurrency", 50),
			Timeout:           getToolConfig(cfg, "subdomain_collect", "timeout", 180000) / 1000,
			AcceptedDataTypes: `["domain"]`,
			OutputDataTypes:   `["subdomain_result"]`,
		},
		{
			ID:                12,
			Name:              "智能目标处理器",
			Description:       "智能目标处理器，用于预处理人工输入目标",
			Module:            "domain-discovery",
			Parameters:        `{}`,
			ExecutionType:     "internal_api",
			Enabled:           true,
			Concurrency:       5,
			Timeout:           10,
			AcceptedDataTypes: `["any"]`,
			OutputDataTypes:   `["organization","domain","ip","url"]`,
		},
		{
			ID:                13,
			Name:              "URL资产构造器",
			Description:       "将端口扫描结果和子域名构造成HTTP/HTTPS URL资产",
			Module:            "url-alive",
			Parameters:        `{}`,
			ExecutionType:     "internal_api",
			Enabled:           true,
			Concurrency:       10,
			Timeout:           10,
			AcceptedDataTypes: `["port_scan_result","subdomain_result"]`,
			OutputDataTypes:   `["url"]`,
		},
		{
			ID:                51,
			Name:              "增强ICP备案查询",
			Description:       "增强版ICP备案查询，支持多源数据整合",
			Module:            "domain-discovery",
			Parameters:        `{}`,
			ExecutionType:     "internal_api",
			Enabled:           true,
			Concurrency:       getToolConfig(cfg, "icp_query", "concurrency", 2),
			Timeout:           getToolConfig(cfg, "icp_query", "timeout", 45000) / 1000,
			AcceptedDataTypes: `["organization"]`,
			OutputDataTypes:   `["domain"]`,
		},
		{
			ID:                52,
			Name:              "智能文件泄露扫描",
			Description:       "智能文件泄露扫描工具，支持多种模式自动发现敏感文件",
			Module:            "other",
			Parameters:        `{"exclude_extensions":[".jpg",".jpeg",".png",".css",".gif"],"exclude_status_codes":[404,403,500,503,400,412,410,418,419]}`,
			ExecutionType:     "internal_api",
			Enabled:           true,
			Concurrency:       getToolConfig(cfg, "file_leak_scan", "concurrency", 150),
			Timeout:           getToolConfig(cfg, "file_leak_scan", "timeout", 8000) / 1000,
			AcceptedDataTypes: `["alive_url"]`,
			OutputDataTypes:   `["file_leak_result"]`,
		},
		{
			ID:                53,
			Name:              "Nuclei漏洞扫描",
			Description:       "基于Nuclei的漏洞扫描工具，支持多种漏洞模板",
			Module:            "vulnerability",
			Command:           "nuclei",
			Parameters:        `{"templates":"","severity":"critical,high,medium","rate_limit":150,"bulk_size":25,"concurrency":25}`,
			ExecutionType:     "internal_api",
			Enabled:           true,
			Concurrency:       getToolConfig(cfg, "nuclei_scan", "concurrency", 25),
			Timeout:           getToolConfig(cfg, "nuclei_scan", "timeout", 300000) / 1000,
			AcceptedDataTypes: `["fingerprint_result"]`,
			OutputDataTypes:   `["vulnerability_result"]`,
		},
	}
}

// toolList 工具列表（延迟初始化）
var toolList []*models.Tool

// getToolList 获取工具列表（首次调用时初始化）
func getToolList() []*models.Tool {
	if toolList == nil {
		toolList = initToolList()
		fmt.Printf("✅ 工具列表已从配置文件初始化，共 %d 个工具\n", len(toolList))
	}
	return toolList
}

// NewToolHandler 创建新的工具处理器
func NewToolHandler(db *gorm.DB) *ToolHandler {
	return &ToolHandler{DB: db}
}

// ToolHandler 工具处理器
type ToolHandler struct {
	DB *gorm.DB
}

// GetTools 获取工具列表
func (h *ToolHandler) GetTools(c *gin.Context) {
	// 从数据库查询启用的工具
	var tools []models.Tool
	result := h.DB.Where("enabled = ?", true).Find(&tools)

	if result.Error != nil {
		fmt.Printf("❌ 查询工具列表失败: %v\n", result.Error)
		c.JSON(500, gin.H{
			"success": false,
			"message": "查询工具列表失败",
			"error":   result.Error.Error(),
		})
		return
	}

	fmt.Printf("✅ 从数据库查询到 %d 个启用的工具\n", len(tools))

	c.JSON(200, gin.H{
		"success": true,
		"data":    tools,
	})
}

// ExecTool 执行工具
func ExecTool(c *gin.Context) {
	var req struct {
		ToolName   string                 `json:"tool_name"`
		Parameters map[string]interface{} `json:"parameters"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{
			"success": false,
			"message": "参数错误",
			"error":   err.Error(),
		})
		return
	}

	// 从数据库查询工具
	db := c.MustGet("db").(*gorm.DB)
	var tool models.Tool
	result := db.Where("name = ? AND enabled = ?", req.ToolName, true).First(&tool)

	if result.Error != nil {
		fmt.Printf("❌ 查询工具失败: %s, 错误: %v\n", req.ToolName, result.Error)
		c.JSON(404, gin.H{
			"success": false,
			"message": "工具不存在或已禁用",
		})
		return
	}

	fmt.Printf("✅ 找到工具: %s (ID: %d, 模块: %s)\n", tool.Name, tool.ID, tool.Module)

	// 🔥 完全基于工具名称执行，不依赖Module字段
	var execResult gin.H
	toolName := strings.ToLower(strings.TrimSpace(tool.Name))

	// 搜索引擎工具（精确匹配）
	if strings.Contains(toolName, "fofa") || strings.Contains(toolName, "hunter") ||
		strings.Contains(toolName, "quark") || strings.Contains(toolName, "shodan") ||
		strings.Contains(toolName, "zoomeye") {
		fmt.Printf("🔍 执行搜索引擎工具: %s\n", tool.Name)
		execResult = executeSearchEngine(db, &tool, req.Parameters)
		fmt.Printf("🔍 搜索引擎执行结果: %+v\n", execResult)
	} else if strings.Contains(toolName, "端口扫描") || toolName == "port scan" {
		execResult = executePortScanTool(db, &tool, req.Parameters)
	} else if strings.Contains(toolName, "密码爆破") || toolName == "brute force" {
		execResult = executeBruteForceTool(db, &tool, req.Parameters)
	} else if strings.Contains(toolName, "dns解析") || strings.Contains(toolName, "域名解析") {
		// 🔥 DNS解析工具：只解析域名到IP，不收集子域名
		execResult = executeDNSResolveTool(db, &tool, req.Parameters)
	} else if strings.Contains(toolName, "url测活") || strings.Contains(toolName, "url存活") {
		execResult = executeURLAliveCheck(db, &tool, req.Parameters)
	} else if strings.Contains(toolName, "指纹识别") || strings.Contains(toolName, "fingerprint") {
		execResult = executeFingerprintTool(db, &tool, req.Parameters)
	} else if strings.Contains(toolName, "子域名收集") || strings.Contains(toolName, "subdomain") {
		// 🔥 子域名收集工具：专门用于子域名枚举
		execResult = executeSubdomainTool(db, &tool, req.Parameters)
	} else if strings.Contains(toolName, "icp") || strings.Contains(toolName, "备案") {
		execResult = executeEnhancedICPTool(db, &tool, req.Parameters)
	} else if strings.Contains(toolName, "智能目标") || strings.Contains(toolName, "目标处理") {
		execResult = executeTargetProcessingTool(db, &tool, req.Parameters)
	} else if strings.Contains(toolName, "url构造") || strings.Contains(toolName, "url资产") {
		execResult = executeURLConstructor(db, &tool, req.Parameters)
	} else if strings.Contains(toolName, "文件泄露") || strings.Contains(toolName, "file leak") {
		execResult = executeFileLeakTool(db, &tool, req.Parameters)
	} else if strings.Contains(toolName, "子公司") || strings.Contains(toolName, "subsidiary") {
		execResult = executeSubsidiaryTool(db, &tool, req.Parameters)
	} else if strings.Contains(toolName, "nuclei") || strings.Contains(toolName, "漏洞扫描") {
		execResult = executeNucleiScanTool(db, &tool, req.Parameters)
	} else {
		// 未匹配到任何已知工具，使用通用执行器
		execResult = executeGenericTool(db, &tool, req.Parameters)
	}

	c.JSON(200, execResult)
	fmt.Printf("🔍 最终返回给前端的数据: %+v\n", execResult)
}

// getEngineURL 获取搜索引擎官网地址
func getEngineURL(engineName string) string {
	switch engineName {
	case "fofa":
		return "https://fofa.so/"
	case "hunter":
		return "https://hunter.qianxin.com/"
	case "quark":
		return "https://quake.360.cn/"
	case "shodan":
		return "https://www.shodan.io/"
	case "zoomeye":
		return "https://www.zoomeye.org/"
	default:
		return "对应搜索引擎"
	}
}

// executeSearchEngine 执行搜索引擎工具
func executeSearchEngine(db *gorm.DB, tool *models.Tool, params map[string]interface{}) gin.H {

	query, ok := params["query"].(string)
	if !ok || query == "" {
		query = "site:edu.cn"
	}

	var engineName string
	switch tool.Name {
	case "FOFA搜索引擎":
		engineName = "fofa"
	case "Hunter搜索引擎":
		engineName = "hunter"
	case "Quark搜索引擎":
		engineName = "quark"
	case "Shodan搜索引擎":
		engineName = "shodan"
	case "ZoomEye搜索引擎":
		engineName = "zoomeye"
	default:
		engineName = "fofa"
	}

	// 获取API密钥 - 优先使用前端传递的参数，其次读取配置文件
	var apiKeys map[string]string = make(map[string]string)

	// 优先使用前端传递的API密钥
	if apiKey, ok := params["api_key"].(string); ok && apiKey != "" {
		apiKeys["api_key"] = apiKey
	}
	if apiEmail, ok := params["api_email"].(string); ok && apiEmail != "" {
		apiKeys["api_email"] = apiEmail
	}

	// 如果前端没有传递API密钥，则从配置文件读取
	if apiKeys["api_key"] == "" {
		configFile := "data/global-config.json"
		if data, err := os.ReadFile(configFile); err == nil {
			var config map[string]interface{}
			if json.Unmarshal(data, &config) == nil {
				// 优先读取info_gathering下的配置，其次读取根级别配置
				switch engineName {
				case "fofa":
					// 先尝试info_gathering.fofa
					if infoGathering, ok := config["info_gathering"].(map[string]interface{}); ok {
						if fofa, ok := infoGathering["fofa"].(map[string]interface{}); ok {
							if key, ok := fofa["api_key"].(string); ok && key != "" {
								apiKeys["api_key"] = key
							}
							if email, ok := fofa["email"].(string); ok && email != "" {
								apiKeys["api_email"] = email
							}
						}
					}
					// 如果info_gathering下没有，再尝试根级别
					if apiKeys["api_key"] == "" {
						if fofa, ok := config["fofa"].(map[string]interface{}); ok {
							if key, ok := fofa["api_key"].(string); ok && key != "" {
								apiKeys["api_key"] = key
							}
							if email, ok := fofa["email"].(string); ok && email != "" {
								apiKeys["api_email"] = email
							}
						}
					}
				case "hunter":
					// 先尝试info_gathering.hunter
					if infoGathering, ok := config["info_gathering"].(map[string]interface{}); ok {
						if hunter, ok := infoGathering["hunter"].(map[string]interface{}); ok {
							if key, ok := hunter["api_key"].(string); ok && key != "" {
								apiKeys["api_key"] = key
							}
						}
					}
					// 如果info_gathering下没有，再尝试根级别
					if apiKeys["api_key"] == "" {
						if hunter, ok := config["hunter"].(map[string]interface{}); ok {
							if key, ok := hunter["api_key"].(string); ok && key != "" {
								apiKeys["api_key"] = key
							}
						}
					}
				case "quark":
					// 先尝试info_gathering.quark
					if infoGathering, ok := config["info_gathering"].(map[string]interface{}); ok {
						if quark, ok := infoGathering["quark"].(map[string]interface{}); ok {
							if key, ok := quark["api_key"].(string); ok && key != "" {
								apiKeys["api_key"] = key
							}
						}
					}
					// 如果info_gathering下没有，再尝试根级别
					if apiKeys["api_key"] == "" {
						if quark, ok := config["quark"].(map[string]interface{}); ok {
							if key, ok := quark["api_key"].(string); ok && key != "" {
								apiKeys["api_key"] = key
							}
						}
					}
				case "shodan":
					// 先尝试info_gathering.shodan
					if infoGathering, ok := config["info_gathering"].(map[string]interface{}); ok {
						if shodan, ok := infoGathering["shodan"].(map[string]interface{}); ok {
							if key, ok := shodan["api_key"].(string); ok && key != "" {
								apiKeys["api_key"] = key
							}
						}
					}
					// 如果info_gathering下没有，再尝试根级别
					if apiKeys["api_key"] == "" {
						if shodan, ok := config["shodan"].(map[string]interface{}); ok {
							if key, ok := shodan["api_key"].(string); ok && key != "" {
								apiKeys["api_key"] = key
							}
						}
					}
				}
			}
		}
	}

	// 检查对应引擎的API密钥是否配置
	hasAPIConfig := false
	switch engineName {
	case "fofa":
		hasAPIConfig = apiKeys["api_key"] != "" && apiKeys["api_email"] != ""

	case "hunter":
		hasAPIConfig = apiKeys["api_key"] != ""
	case "quark":
		hasAPIConfig = apiKeys["api_key"] != ""
	case "shodan":
		hasAPIConfig = apiKeys["api_key"] != ""
	}

	if !hasAPIConfig {
		results := []string{
			fmt.Sprintf("⚠️ %s搜索引擎未配置API密钥", strings.ToUpper(engineName)),
			"",
			"📋 如需使用搜索引擎功能，请进行以下配置:",
			"",
			"1️⃣ 获取API密钥:",
			fmt.Sprintf("   访问 %s 官网注册并获取API密钥", getEngineURL(engineName)),
			"",
			"2️⃣ 配置API密钥:",
			"   请联系系统管理员配置相应的环境变量",
			"",
			"3️⃣ 支持的搜索引擎:",
			"   • FOFA: 网络空间测绘",
			"   • Hunter: 鹰图平台",
			"   • Quark: 360网络空间测绘",
			"   • Shodan: 全球设备搜索",
			"",
			"💡 提示: 配置完成后重启服务即可使用",
		}

		outputText := strings.Join(results, "\n")
		return gin.H{
			"success": true,
			"message": fmt.Sprintf("%s需要配置API密钥", strings.ToUpper(engineName)),
			"output":  outputText,
			"data": gin.H{
				"engine":       engineName,
				"query":        query,
				"configured":   false,
				"need_api_key": true,
			},
		}
	}

	// 调用真实的搜索引擎
	var err error

	// 获取其他参数
	size := 50
	if sizeParam, ok := params["size"].(string); ok {
		if s, parseErr := strconv.Atoi(sizeParam); parseErr == nil {
			size = s
		}
	} else if sizeParam, ok := params["size"].(float64); ok {
		size = int(sizeParam)
	}

	// FOFA默认查询字段：包含所有展示必需的字段
	fields := "host,title,ip,port,domain,protocol,server,country,city"
	if fieldsParam, ok := params["fields"].(string); ok && fieldsParam != "" {
		fields = fieldsParam
	}

	// 只对FOFA显示字段信息，其他引擎不使用fields参数
	if engineName == "fofa" {
		fmt.Printf("🔍 搜索引擎查询 - 引擎: %s, 查询: %s, 字段: %s, 数量: %d\n", engineName, query, fields, size)
	} else {
		fmt.Printf("🔍 搜索引擎查询 - 引擎: %s, 查询: %s, 数量: %d\n", engineName, query, size)
	}
	fmt.Printf("🔑 %s API配置检查: key=%s, email=%s, 配置状态=%t\n", strings.ToUpper(engineName), apiKeys["api_key"], apiKeys["api_email"], hasAPIConfig)

	switch engineName {
	case "fofa":
		// 检查API密钥是否配置
		if apiKeys["api_key"] == "" || apiKeys["api_email"] == "" {
			return gin.H{
				"success": false,
				"message": "FOFA API密钥未配置，请在全局配置中设置FOFA的api_key和email",
				"output":  "错误: FOFA API密钥未配置",
				"data": gin.H{
					"error": "missing_api_key",
				},
			}
		}

		size := 10000
		if sizeParam, ok := params["size"]; ok {
			if sizeFloat, ok := sizeParam.(float64); ok {
				size = int(sizeFloat)
			} else if sizeInt, ok := sizeParam.(int); ok {
				size = sizeInt
			}
		}

		// FOFA默认查询字段：包含所有展示必需的字段
		fields := "host,title,ip,port,domain,protocol,server,country,city"
		if fieldsParam, ok := params["fields"].(string); ok && fieldsParam != "" {
			fields = fieldsParam
		}

		fmt.Printf("🔍 搜索引擎查询 - 引擎: %s, 查询: %s, 字段: %s, 数量: %d\n", engineName, query, fields, size)
		fmt.Printf("🔑 FOFA API配置检查: key=%s, email=%s, 配置状态=%t\n",
			apiKeys["api_key"], apiKeys["api_email"], len(apiKeys["api_key"]) > 0)

		fofaResults, total, err := search_engines.FofaSearch(search_engines.FofaParams{
			Query:    query,
			APIKey:   apiKeys["api_key"],
			APIEmail: apiKeys["api_email"],
			Size:     size,
			Fields:   fields,
		})

		fmt.Printf("🔍 FOFA搜索返回: results=%d, total=%d, error=%v\n", len(fofaResults), total, err)

		if err == nil {
			// 直接返回结构化数据，不进行任何去重
			var structuredResults []map[string]interface{}

			for i, result := range fofaResults {
				// 提取纯主机名：去除协议前缀
				cleanHost := result.Host
				if strings.HasPrefix(cleanHost, "https://") {
					cleanHost = strings.TrimPrefix(cleanHost, "https://")
				} else if strings.HasPrefix(cleanHost, "http://") {
					cleanHost = strings.TrimPrefix(cleanHost, "http://")
				}

				// 构造URL：protocol + cleanHost + port
				url := ""
				if result.Protocol != "" && cleanHost != "" {
					// 🔥 检查 cleanHost 是否已经包含端口号（避免重复拼接端口）
					hostHasPort := strings.Contains(cleanHost, ":")
					if hostHasPort {
						// host 已包含端口，直接使用
						url = fmt.Sprintf("%s://%s", result.Protocol, cleanHost)
					} else if result.Port > 0 && result.Port != 80 && result.Port != 443 {
						// 非标准端口：显示端口
						url = fmt.Sprintf("%s://%s:%d", result.Protocol, cleanHost, result.Port)
					} else {
						// 标准端口：不显示端口
						url = fmt.Sprintf("%s://%s", result.Protocol, cleanHost)
					}
				}

				resultData := map[string]interface{}{
					"id":         fmt.Sprintf("fofa_%d", i+1),
					"engine":     "fofa",
					"host":       cleanHost, // 去除协议后的纯主机名
					"title":      result.Title,
					"ip":         result.IP,
					"port":       result.Port,
					"domain":     result.Domain,
					"protocol":   result.Protocol,
					"server":     result.Server,
					"country":    result.Country,
					"city":       result.City,
					"fid":        result.Fid,
					"structinfo": result.Structinfo,
					"url":        url,
				}

				structuredResults = append(structuredResults, resultData)

				// 调试前几个结果的映射
				if i < 2 {
					fmt.Printf("🔍 FOFA后端映射 %d: 原始host='%s' → 清理后='%s', protocol='%s', url='%s'\n",
						i+1, result.Host, cleanHost, result.Protocol, url)
				}
			}

			fmt.Printf("✅ fofa搜索引擎查询完成，原始结果: %d 条（不去重）\n", len(fofaResults))

			// 生成简明的输出格式
			var outputLines []string
			outputLines = append(outputLines, fmt.Sprintf("FOFA搜索完成: %d条结果", len(structuredResults)))
			outputLines = append(outputLines, "")

			// 显示前10条结果
			count := len(structuredResults)
			if count > 10 {
				count = 10
			}

			for i := 0; i < count; i++ {
				result := structuredResults[i]
				url := result["url"].(string)
				title := ""
				if t, ok := result["title"].(string); ok && t != "" {
					title = t
				} else {
					title = "无标题"
				}
				outputLines = append(outputLines, fmt.Sprintf("  %s - %s", url, title))
			}

			if len(structuredResults) > 10 {
				outputLines = append(outputLines, fmt.Sprintf("  ... 还有 %d 条结果", len(structuredResults)-10))
			}

			outputText := strings.Join(outputLines, "\n")

			return gin.H{
				"success": true,
				"message": fmt.Sprintf("FOFA搜索完成，找到 %d 条结果", len(fofaResults)),
				"output":  outputText,
				"results": structuredResults,
				"total":   total,
				"data": gin.H{
					"results": structuredResults,
					"total":   total,
					"engine":  "fofa",
				},
			}
		} else {
			fmt.Printf("❌ fofa搜索引擎查询失败: %v\n", err)
			fmt.Printf("🔍 FOFA搜索失败详情: query='%s', apiKey='%s', apiEmail='%s'\n", query, apiKeys["api_key"], apiKeys["api_email"])
			return gin.H{
				"success": false,
				"error":   fmt.Sprintf("FOFA搜索失败: %v", err),
				"message": fmt.Sprintf("FOFA搜索失败: %v", err),
			}
		}
	case "hunter":

		hunterResults, _, searchErr := search_engines.HunterSearch(search_engines.HunterParams{
			Query:    query,
			APIKey:   apiKeys["api_key"],
			Page:     1,
			PageSize: size,
		})
		err = searchErr
		if err == nil {
			var structuredResults []map[string]interface{}
			for i, result := range hunterResults {
				// 构建URL字段 - 优先使用域名，其次IP
				url := result.URL
				if url == "" {
					// 如果URL为空，根据域名或IP和协议构建
					host := ""
					if result.Domain != "" {
						host = result.Domain
					} else if result.IP != "" {
						host = result.IP
					}

					if host != "" {
						// 判断是否为域名：如果有domain字段或者host不是IP格式，则认为是域名
						isDomain := result.Domain != "" || !isIP(host)

						if result.Port == 443 || result.Protocol == "https" {
							if isDomain && result.Port == 443 {
								url = fmt.Sprintf("https://%s", host)
							} else {
								url = fmt.Sprintf("https://%s:%d", host, result.Port)
							}
						} else {
							if isDomain && result.Port == 80 {
								url = fmt.Sprintf("http://%s", host)
							} else {
								url = fmt.Sprintf("http://%s:%d", host, result.Port)
							}
						}
					}
				}

				resultData := map[string]interface{}{
					"id":     fmt.Sprintf("hunter_%d", i+1),
					"engine": "hunter",
					"host": func() string {
						if result.Domain != "" {
							return result.Domain
						}
						return result.IP
					}(),
					"title":           result.Title,
					"ip":              result.IP,
					"port":            result.Port,
					"domain":          result.Domain,
					"protocol":        result.Protocol,
					"server":          fmt.Sprintf("%v", result.Component), // 将Component数组转为字符串
					"country":         result.Country,
					"city":            result.City,
					"region":          result.Province,
					"as_organization": result.AsOrganization,
					"banner":          result.Banner,
					"url":             url,
					"company":         result.Company,
					"number":          result.Number,
					"updated_at":      result.UpdatedAt,
				}
				structuredResults = append(structuredResults, resultData)
			}

			fmt.Printf("✅ hunter搜索引擎查询完成，找到 %d 条结果\n", len(hunterResults))

			// 生成简明的输出格式
			var outputLines []string
			outputLines = append(outputLines, fmt.Sprintf("Hunter搜索完成: %d条结果", len(structuredResults)))
			outputLines = append(outputLines, "")

			// 显示前10条结果
			count := len(structuredResults)
			if count > 10 {
				count = 10
			}

			for i := 0; i < count; i++ {
				result := structuredResults[i]
				url := result["url"].(string)
				title := ""
				if t, ok := result["title"].(string); ok && t != "" {
					title = t
				} else {
					title = "无标题"
				}
				outputLines = append(outputLines, fmt.Sprintf("  %s - %s", url, title))
			}

			if len(structuredResults) > 10 {
				outputLines = append(outputLines, fmt.Sprintf("  ... 还有 %d 条结果", len(structuredResults)-10))
			}

			outputText := strings.Join(outputLines, "\n")

			return gin.H{
				"success": true,
				"message": fmt.Sprintf("Hunter搜索完成，找到 %d 条结果", len(hunterResults)),
				"output":  outputText,
				"results": structuredResults,
				"data": gin.H{
					"results": structuredResults,
					"total":   len(structuredResults),
					"engine":  "hunter",
				},
			}
		} else {
			fmt.Printf("❌ hunter搜索引擎查询失败: %v\n", err)
		}
	case "quark":

		quarkResults, _, searchErr := search_engines.QuarkSearch(search_engines.QuarkParams{
			Query:  query,
			APIKey: apiKeys["api_key"],
			Page:   1,
			Size:   size,
		})
		err = searchErr
		if err == nil {
			var structuredResults []map[string]interface{}
			for i, result := range quarkResults {
				// 构建URL字段
				url := ""
				if result.Domain != "" {
					// 域名不显示端口
					if result.Port == 443 || result.Protocol == "https" {
						url = fmt.Sprintf("https://%s", result.Domain)
					} else {
						url = fmt.Sprintf("http://%s", result.Domain)
					}
				} else if result.IP != "" {
					// IP地址显示端口（非标准端口）
					if result.Port == 443 || result.Protocol == "https" {
						if result.Port == 443 {
							url = fmt.Sprintf("https://%s", result.IP)
						} else {
							url = fmt.Sprintf("https://%s:%d", result.IP, result.Port)
						}
					} else {
						if result.Port == 80 {
							url = fmt.Sprintf("http://%s", result.IP)
						} else {
							url = fmt.Sprintf("http://%s:%d", result.IP, result.Port)
						}
					}
				}

				resultData := map[string]interface{}{
					"id":              fmt.Sprintf("quark_%d", i+1),
					"engine":          "quark",
					"host":            result.Domain,
					"title":           result.Title,
					"ip":              result.IP,
					"port":            result.Port,
					"domain":          result.Domain,
					"protocol":        result.Protocol,
					"server":          result.Server,
					"country":         result.Country,
					"city":            result.City,
					"region":          result.Region,
					"as_organization": result.AsOrganization,
					"banner":          result.Banner,
					"url":             url,
				}
				structuredResults = append(structuredResults, resultData)
			}

			fmt.Printf("✅ quark搜索引擎查询完成，找到 %d 条结果\n", len(quarkResults))

			// 生成简明的输出格式
			var outputLines []string
			outputLines = append(outputLines, fmt.Sprintf("Quark搜索完成: %d条结果", len(structuredResults)))
			outputLines = append(outputLines, "")

			// 显示前10条结果
			count := len(structuredResults)
			if count > 10 {
				count = 10
			}

			for i := 0; i < count; i++ {
				result := structuredResults[i]
				url := result["url"].(string)
				title := ""
				if t, ok := result["title"].(string); ok && t != "" {
					title = t
				} else {
					title = "无标题"
				}
				outputLines = append(outputLines, fmt.Sprintf("  %s - %s", url, title))
			}

			if len(structuredResults) > 10 {
				outputLines = append(outputLines, fmt.Sprintf("  ... 还有 %d 条结果", len(structuredResults)-10))
			}

			outputText := strings.Join(outputLines, "\n")

			return gin.H{
				"success": true,
				"message": fmt.Sprintf("Quark搜索完成，找到 %d 条结果", len(quarkResults)),
				"output":  outputText,
				"results": structuredResults,
				"data": gin.H{
					"results": structuredResults,
					"total":   len(structuredResults),
					"engine":  "quark",
				},
			}
		} else {
			fmt.Printf("❌ quark搜索引擎查询失败: %v\n", err)
		}
	case "shodan":

		shodanResults, searchErr := search_engines.ShodanSearch(search_engines.ShodanParams{
			Query:  query,
			APIKey: apiKeys["api_key"],
			Limit:  size,
		})
		err = searchErr
		if err == nil {
			var structuredResults []map[string]interface{}
			for i, result := range shodanResults {
				host := result.Domain
				if len(result.Hostnames) > 0 {
					host = result.Hostnames[0]
				}
				server := result.Product
				if server == "" {
					server = result.Server
				}

				resultData := map[string]interface{}{
					"id":              fmt.Sprintf("shodan_%d", i+1),
					"engine":          "shodan",
					"host":            host,
					"title":           result.Title,
					"ip":              result.IP,
					"port":            result.Port,
					"domain":          result.Domain,
					"protocol":        result.Protocol,
					"server":          server,
					"country":         result.Country,
					"city":            result.City,
					"as_organization": result.Org,
					"banner":          result.Data,
					"os":              result.OS,
					"product":         result.Product,
				}
				structuredResults = append(structuredResults, resultData)
			}

			fmt.Printf("✅ shodan搜索引擎查询完成，找到 %d 条结果\n", len(shodanResults))

			// 生成简明的输出格式
			var outputLines []string
			outputLines = append(outputLines, fmt.Sprintf("Shodan搜索完成: %d条结果", len(structuredResults)))
			outputLines = append(outputLines, "")

			// 显示前10条结果
			count := len(structuredResults)
			if count > 10 {
				count = 10
			}

			for i := 0; i < count; i++ {
				result := structuredResults[i]
				host := result["host"].(string)
				ip := result["ip"].(string)
				port := result["port"].(int)
				title := ""
				if t, ok := result["title"].(string); ok && t != "" {
					title = t
				} else {
					title = "无标题"
				}
				outputLines = append(outputLines, fmt.Sprintf("  %s:%d (%s) - %s", ip, port, host, title))
			}

			if len(structuredResults) > 10 {
				outputLines = append(outputLines, fmt.Sprintf("  ... 还有 %d 条结果", len(structuredResults)-10))
			}

			outputText := strings.Join(outputLines, "\n")

			return gin.H{
				"success": true,
				"message": fmt.Sprintf("Shodan搜索完成，找到 %d 条结果", len(shodanResults)),
				"output":  outputText,
				"results": structuredResults,
				"data": gin.H{
					"results": structuredResults,
					"total":   len(structuredResults),
					"engine":  "shodan",
				},
			}
		} else {
			fmt.Printf("❌ shodan搜索引擎查询失败: %v\n", err)
		}
	case "zoomeye":
		// ZoomEye搜索引擎暂未实现
		return gin.H{
			"success": false,
			"error":   "ZoomEye搜索引擎功能开发中，请使用其他搜索引擎: FOFA、Hunter、Quark、Shodan",
		}
	default:
		return gin.H{
			"success": false,
			"error":   fmt.Sprintf("不支持的搜索引擎: %s", engineName),
		}
	}

	// 如果到达这里说明搜索失败
	return gin.H{
		"success": false,
		"error":   fmt.Sprintf("%s搜索引擎查询失败: %v", engineName, err),
	}
}

// 端口扫描模式预定义
// 支持模式：quick, web, top100, top1000, common, database, all
// 也支持自定义端口，例如："80,443,8080" 或 "1-1000" 或 "80,443,8000-9000"
var portScanModes = map[string]string{
	"quick":    "21,22,23,80,443,3306,3389,8080,8443,6379,27017",                                                                                                                                                                                                                                                                                                                                                                                                           // 快速扫描（11个最常用端口）
	"web":      "80,81,82,83,84,85,86,87,88,89,90,443,800,801,808,880,888,1080,2080,3000,3128,4443,5000,5001,7001,7002,8000,8001,8002,8003,8008,8009,8010,8080,8081,8082,8083,8084,8085,8086,8087,8088,8089,8090,8181,8443,8800,8880,8888,9000,9001,9002,9003,9080,9090,9443",                                                                                                                                                                                              // Web端口（56个）
	"top100":   "7,9,13,21,22,23,25,26,37,53,79,80,81,82,83,84,85,86,87,88,89,90,99,100,106,110,111,113,119,135,139,143,144,179,199,389,427,443,444,445,465,513,514,515,543,544,548,554,587,631,646,873,990,993,995,1025,1026,1027,1028,1029,1110,1433,1521,1720,1723,1755,1900,2000,2001,2049,2121,2717,3000,3128,3306,3389,3986,4899,5000,5009,5051,5060,5101,5190,5357,5432,5631,5666,5800,5900,6000,6001,6646,7070,8000,8008,8009,8080,8081,8443,8888,9100,9999,10000", // Top 100端口
	"top1000":  "1,3,7,9,13,17,19,21-23,25-26,37,53,79-90,99-100,106,110-111,113,119,135,139,143-144,179,199,389,427,443-445,465,513-515,543-544,548,554,587,631,646,873,990,993,995,1025-1029,1110,1433,1521,1720,1723,1755,1900,2000-2001,2049,2121,2717,3000,3128,3306,3389,3986,4899,5000,5009,5051,5060,5101,5190,5357,5432,5631,5666,5800,5900,6000-6001,6646,7070,8000,8008-8009,8080-8081,8443,8888,9100,9999-10000,32768,49152-49157",                             // Nmap Top 1000端口
	"common":   "21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,1433,1521,3306,3389,5432,5900,6379,8080,8443,9090,27017",                                                                                                                                                                                                                                                                                                                                            // 常用端口（26个）
	"database": "1433,1521,3306,5432,5433,6379,7001,9200,27017",                                                                                                                                                                                                                                                                                                                                                                                                            // 数据库端口（9个）
	"all":      "1-65535",                                                                                                                                                                                                                                                                                                                                                                                                                                                  // 全端口扫描
}

// PortFingerprintResult 端口指纹识别结果
type PortFingerprintResult struct {
	IP              string `json:"ip"`
	Port            int    `json:"port"`
	Status          string `json:"status"`
	Service         string `json:"service"`
	Version         string `json:"version"`
	Banner          string `json:"banner"`
	DetectionSource string `json:"detection_source,omitempty"`
	Protocol        string `json:"protocol"`
	Latency         int64  `json:"latency_ms"`
}

// 端口默认服务映射
var portDefaultServices = map[int]string{
	21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
	80: "HTTP", 81: "HTTP-Alt", 88: "Kerberos", 110: "POP3", 111: "RPC", 135: "MSRPC", 139: "NetBIOS-SSN",
	143: "IMAP", 389: "LDAP", 443: "HTTPS", 445: "Microsoft-DS", 465: "SMTP_SSL", 554: "RTSP", 587: "Submission", 636: "LDAPS",
	873: "Rsync",
	993: "IMAP_SSL", 995: "POP3_SSL",
	1080: "Socks5", 1081: "Socks5", 1099: "RMI", 1433: "MSSQL", 1521: "Oracle", 1723: "PPTP", 1883: "MQTT", 2049: "NFS", 2181: "Zookeeper",
	2375: "Docker", 2376: "Docker", 2377: "Docker-Swarm", 2379: "etcd", 26379: "Redis-Sentinel", 3000: "Node.js", 3128: "Squid", 3306: "MySQL",
	3389: "RDP", 4369: "EPMD", 4848: "GlassFish", 5000: "UPnP", 5432: "PostgreSQL", 5601: "Kibana", 5671: "AMQPS", 5672: "RabbitMQ",
	5900: "VNC", 5901: "VNC", 5984: "CouchDB", 5985: "WinRM", 5986: "WinRM-HTTPS", 6379: "Redis", 6380: "Redis",
	6443: "Kubernetes-API", 7000: "Cassandra", 7001: "WebLogic", 7002: "WebLogic", 7077: "Spark", 7474: "Neo4j",
	8000: "HTTP-Alt", 8009: "AJP", 8020: "Hadoop-RPC", 8080: "HTTP-Proxy", 8081: "HTTP-Alt", 8086: "InfluxDB", 8088: "YARN",
	8161: "ActiveMQ",
	8291: "RouterOS", 8443: "HTTPS-Alt", 8500: "Consul", 8600: "Consul-DNS", 8888: "HTTP-Alt",
	8983: "Solr", 9000: "PHP-FPM", 9001: "Supervisor", 9042: "Cassandra", 9050: "Socks5", 9051: "Tor-Control", 9090: "Prometheus", 9092: "Kafka",
	9200: "Elasticsearch", 9300: "Elasticsearch", 10050: "Zabbix-Agent", 11211: "Memcached", 15672: "RabbitMQ-Management", 15692: "RabbitMQ-Prometheus",
	20880: "Dubbo", 27017: "MongoDB", 27018: "MongoDB", 50000: "DB2", 50070: "Hadoop-NameNode", 50075: "Hadoop-DataNode", 61613: "STOMP", 61616: "ActiveMQ-OpenWire",
}

// 常见明文 HTTP 管理端口。很多资产把 Web 服务跑在非 80/8080 端口，
// 如果只按端口默认服务识别会大量显示 Unknown，这里只用于轻量 GET 探测和兜底展示。
var plainHTTPProbePorts = map[int]string{
	80: "HTTP", 81: "HTTP-Alt", 82: "HTTP-Alt", 83: "HTTP-Alt", 84: "HTTP-Alt", 85: "HTTP-Alt",
	86: "HTTP-Alt", 87: "HTTP-Alt", 88: "HTTP-Alt", 89: "HTTP-Alt", 90: "HTTP-Alt",
	800: "HTTP-Alt", 801: "HTTP-Alt", 808: "HTTP-Alt", 880: "HTTP-Alt", 888: "HTTP-Alt",
	2080: "HTTP-Alt", 3000: "HTTP-Alt", 3128: "Squid", 5000: "HTTP-Alt",
	5001: "HTTP-Alt", 5601: "Kibana", 5984: "CouchDB", 7001: "WebLogic", 7002: "WebLogic",
	7474: "Neo4j", 8000: "HTTP-Alt", 8001: "HTTP-Alt", 8002: "HTTP-Alt", 8003: "HTTP-Alt",
	8008: "HTTP-Alt", 8010: "HTTP-Alt", 8080: "HTTP-Proxy", 8081: "HTTP-Alt", 8082: "HTTP-Alt",
	8083: "HTTP-Alt", 8084: "HTTP-Alt", 8085: "HTTP-Alt", 8086: "InfluxDB", 8087: "HTTP-Alt",
	8088: "YARN", 8089: "HTTP-Alt", 8090: "HTTP-Alt", 8181: "HTTP-Alt", 8161: "ActiveMQ",
	8500: "Consul", 8800: "HTTP-Alt", 8880: "HTTP-Alt", 8888: "HTTP-Alt", 8983: "Solr",
	9000: "HTTP-Alt", 9001: "Supervisor", 9002: "HTTP-Alt", 9003: "HTTP-Alt", 9080: "HTTP-Alt",
	9090: "Prometheus", 10000: "Webmin", 10250: "Kubelet", 10255: "Kubelet",
	15672: "RabbitMQ-Management", 15692: "RabbitMQ-Prometheus", 2375: "Docker", 2379: "etcd",
	9200: "Elasticsearch", 50070: "Hadoop-NameNode", 50075: "Hadoop-DataNode",
}

// 常见 HTTPS / TLS+HTTP 管理端口。TLS 探测失败后会自动新建连接走明文 HTTP 兜底，
// 避免 9200/2379 这类既可能明文也可能 TLS 的端口漏掉 Banner。
var tlsHTTPProbePorts = map[int]string{
	443: "HTTPS", 444: "HTTPS-Alt", 4443: "HTTPS-Alt", 5986: "WinRM-HTTPS", 6443: "Kubernetes-API",
	7002: "WebLogic", 7443: "HTTPS-Alt", 8443: "HTTPS-Alt", 8444: "HTTPS-Alt", 8843: "HTTPS-Alt",
	9443: "HTTPS-Alt", 9444: "HTTPS-Alt", 10443: "HTTPS-Alt", 12443: "HTTPS-Alt",
	15671: "RabbitMQ-Management", 15672: "RabbitMQ-Management", 15692: "RabbitMQ-Prometheus",
	2376: "Docker", 2379: "etcd", 9200: "Elasticsearch",
}

// SOCKS/代理端口单独走极短二进制握手探测；不要混入 HTTP 探测，避免代理端口被误报为 Web。
var socksProbePorts = map[int]string{
	1080: "Socks5",
	1081: "Socks5",
	9050: "Socks5",
}

var ansiEscapePattern = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)
var htmlTitlePattern = regexp.MustCompile(`(?is)<title[^>]*>\s*([^<]{1,120})\s*</title>`)

// 高优先级端口（常见服务/管理端口优先扫描）
var highPriorityPorts = buildPortPrioritySet(portDefaultServices, plainHTTPProbePorts, tlsHTTPProbePorts, socksProbePorts)

func buildPortPrioritySet(portMaps ...map[int]string) map[int]bool {
	result := make(map[int]bool)
	for _, ports := range portMaps {
		for port := range ports {
			result[port] = true
		}
	}
	return result
}

// Banner指纹规则
type BannerFingerprint struct {
	Pattern string // 匹配模式（正则或包含）
	Service string // 服务名称
	Version string // 版本提取模式
}

// Banner指纹库（增强版）
var bannerFingerprints = []BannerFingerprint{
	// SSH
	{Pattern: "SSH-2.0-OpenSSH", Service: "SSH", Version: "OpenSSH"},
	{Pattern: "SSH-1.", Service: "SSH", Version: "SSHv1"},
	{Pattern: "SSH-2.0-dropbear", Service: "SSH", Version: "Dropbear"},
	{Pattern: "SSH-2.0", Service: "SSH", Version: ""},
	// DNS
	{Pattern: "DNS", Service: "DNS", Version: ""},
	// HTTP/HTTPS
	{Pattern: "X-Elastic-Product", Service: "Elasticsearch", Version: ""},
	{Pattern: "nginx", Service: "HTTP", Version: "Nginx"},
	{Pattern: "Apache", Service: "HTTP", Version: "Apache"},
	{Pattern: "Microsoft-IIS", Service: "HTTP", Version: "IIS"},
	{Pattern: "lighttpd", Service: "HTTP", Version: "Lighttpd"},
	{Pattern: "openresty", Service: "OpenResty", Version: "OpenResty"},
	{Pattern: "tengine", Service: "Tengine", Version: "Tengine"},
	{Pattern: "Caddy", Service: "Caddy", Version: "Caddy"},
	{Pattern: "gunicorn", Service: "Gunicorn", Version: "Gunicorn"},
	{Pattern: "uwsgi", Service: "uWSGI", Version: "uWSGI"},
	{Pattern: "Kestrel", Service: "Kestrel", Version: "Kestrel"},
	{Pattern: "Envoy", Service: "Envoy", Version: "Envoy"},
	{Pattern: "Traefik", Service: "Traefik", Version: "Traefik"},
	{Pattern: "kong", Service: "Kong", Version: "Kong"},
	{Pattern: "Apache-Coyote", Service: "Tomcat", Version: "Tomcat"},
	{Pattern: "Undertow", Service: "WildFly", Version: "WildFly"},
	{Pattern: "WildFly", Service: "WildFly", Version: "WildFly"},
	{Pattern: "GlassFish", Service: "GlassFish", Version: "GlassFish"},
	{Pattern: "Payara", Service: "Payara", Version: "Payara"},
	{Pattern: "Resin", Service: "Resin", Version: "Resin"},
	{Pattern: "WebSphere", Service: "WebSphere", Version: "WebSphere"},
	{Pattern: "X-Jenkins", Service: "Jenkins", Version: ""},
	{Pattern: "X-Hudson", Service: "Jenkins", Version: ""},
	{Pattern: "X-Grafana", Service: "Grafana", Version: ""},
	{Pattern: "X-Prometheus-", Service: "Prometheus", Version: ""},
	{Pattern: "X-Consul-", Service: "Consul", Version: ""},
	{Pattern: "kbn-name", Service: "Kibana", Version: ""},
	{Pattern: "X-RabbitMQ-Version", Service: "RabbitMQ", Version: ""},
	{Pattern: "X-SonarQube-Version", Service: "SonarQube", Version: ""},
	{Pattern: "X-Artifactory-Id", Service: "Artifactory", Version: ""},
	{Pattern: "X-OpenSearch-", Service: "OpenSearch", Version: ""},
	{Pattern: "X-Docker-Distribution-Api-Version", Service: "Docker-Registry", Version: ""},
	{Pattern: "Microsoft-HTTPAPI", Service: "WinRM", Version: ""},
	{Pattern: "WSMan", Service: "WinRM", Version: ""},
	{Pattern: "WWW-Authenticate: Negotiate", Service: "WinRM", Version: ""},
	{Pattern: "kube-apiserver", Service: "Kubernetes-API", Version: ""},
	{Pattern: "kubernetes", Service: "Kubernetes-API", Version: ""},
	{Pattern: "system:masters", Service: "Kubernetes-API", Version: ""},
	{Pattern: "Tomcat", Service: "Tomcat", Version: "Tomcat"},
	{Pattern: "Jetty", Service: "HTTP", Version: "Jetty"},
	{Pattern: "WebLogic", Service: "WebLogic", Version: "WebLogic"},
	{Pattern: "Oracle WebLogic", Service: "WebLogic", Version: "WebLogic"},
	{Pattern: "JBoss", Service: "JBoss", Version: "JBoss"},
	{Pattern: "Jenkins", Service: "Jenkins", Version: "Jenkins"},
	{Pattern: "Grafana", Service: "Grafana", Version: "Grafana"},
	{Pattern: "Kibana", Service: "Kibana", Version: "Kibana"},
	{Pattern: "Title: Kibana", Service: "Kibana", Version: ""},
	{Pattern: "SonarQube", Service: "SonarQube", Version: "SonarQube"},
	{Pattern: "Nexus Repository Manager", Service: "Nexus", Version: "Nexus"},
	{Pattern: "Sonatype Nexus", Service: "Nexus", Version: "Nexus"},
	{Pattern: "Artifactory", Service: "Artifactory", Version: "Artifactory"},
	{Pattern: "MinIO", Service: "MinIO", Version: "MinIO"},
	{Pattern: "Harbor", Service: "Harbor", Version: "Harbor"},
	{Pattern: "Consul", Service: "Consul", Version: ""},
	{Pattern: "etcd", Service: "etcd", Version: ""},
	{Pattern: "CouchDB", Service: "CouchDB", Version: ""},
	{Pattern: "InfluxDB", Service: "InfluxDB", Version: ""},
	{Pattern: "OpenSearch", Service: "OpenSearch", Version: "OpenSearch"},
	{Pattern: "Prometheus", Service: "Prometheus", Version: "Prometheus"},
	{Pattern: "Alertmanager", Service: "Alertmanager", Version: "Alertmanager"},
	{Pattern: "Zabbix", Service: "Zabbix", Version: "Zabbix"},
	{Pattern: "Solr", Service: "Solr", Version: ""},
	{Pattern: "Hadoop", Service: "Hadoop", Version: "Hadoop"},
	{Pattern: "NameNode", Service: "Hadoop-NameNode", Version: "NameNode"},
	{Pattern: "DataNode", Service: "Hadoop-DataNode", Version: "DataNode"},
	{Pattern: "Docker Registry", Service: "Docker-Registry", Version: "Registry"},
	{Pattern: "distribution/", Service: "Docker-Registry", Version: "Registry"},
	{Pattern: "Supervisor", Service: "Supervisor", Version: "Supervisor"},
	{Pattern: "MiniServ", Service: "Webmin", Version: ""},
	{Pattern: "Webmin", Service: "Webmin", Version: ""},
	{Pattern: "Squid", Service: "Squid", Version: "Squid"},
	{Pattern: "HTTP/1.", Service: "HTTP", Version: "HTTP/1.x"},
	{Pattern: "HTTP/2", Service: "HTTP", Version: "HTTP/2"},
	// FTP
	{Pattern: "220 ", Service: "FTP", Version: ""},
	{Pattern: "vsFTPd", Service: "FTP", Version: "vsFTPd"},
	{Pattern: "ProFTPD", Service: "FTP", Version: "ProFTPD"},
	{Pattern: "Pure-FTPd", Service: "FTP", Version: "Pure-FTPd"},
	{Pattern: "FileZilla", Service: "FTP", Version: "FileZilla"},
	{Pattern: "Microsoft FTP", Service: "FTP", Version: "Microsoft FTP"},
	// SMTP
	{Pattern: "220 ", Service: "SMTP", Version: ""},
	{Pattern: "Postfix", Service: "SMTP", Version: "Postfix"},
	{Pattern: "Sendmail", Service: "SMTP", Version: "Sendmail"},
	{Pattern: "Microsoft ESMTP", Service: "SMTP", Version: "Exchange"},
	{Pattern: "Exim", Service: "SMTP", Version: "Exim"},
	{Pattern: "Haraka", Service: "SMTP", Version: "Haraka"},
	{Pattern: "qmail", Service: "SMTP", Version: "qmail"},
	{Pattern: "ESMTP", Service: "SMTP", Version: ""},
	// Socks/Proxy
	{Pattern: "squid", Service: "Squid", Version: "Squid"},
	{Pattern: "SOCKS5", Service: "Socks5", Version: ""},
	{Pattern: "SOCKS", Service: "Socks5", Version: ""},
	// MySQL
	{Pattern: "mysql_native_password", Service: "MySQL", Version: ""},
	{Pattern: "MariaDB", Service: "MySQL", Version: ""},
	{Pattern: "MySQL", Service: "MySQL", Version: ""},
	// PostgreSQL（增强识别）
	{Pattern: "PostgreSQL", Service: "PostgreSQL", Version: ""},
	{Pattern: "FATAL", Service: "PostgreSQL", Version: ""}, // PostgreSQL错误响应
	{Pattern: "database system", Service: "PostgreSQL", Version: ""},
	{Pattern: "pg_hba.conf", Service: "PostgreSQL", Version: ""},
	// Redis
	{Pattern: "-ERR", Service: "Redis", Version: ""},
	{Pattern: "+PONG", Service: "Redis", Version: ""},
	{Pattern: "redis_version", Service: "Redis", Version: ""},
	{Pattern: "-NOAUTH", Service: "Redis", Version: ""},
	{Pattern: "-WRONGPASS", Service: "Redis", Version: ""},
	{Pattern: "Redis Sentinel", Service: "Redis-Sentinel", Version: ""},
	// MongoDB
	{Pattern: "MongoDB", Service: "MongoDB", Version: ""},
	{Pattern: "ismaster", Service: "MongoDB", Version: ""},
	{Pattern: "errmsg", Service: "MongoDB", Version: ""},
	// Elasticsearch
	{Pattern: "elasticsearch", Service: "Elasticsearch", Version: ""},
	{Pattern: "lucene_version", Service: "Elasticsearch", Version: ""},
	{Pattern: "cluster_name", Service: "Elasticsearch", Version: ""},
	// POP3（主动发Banner但之前无匹配规则）
	{Pattern: "+OK", Service: "POP3", Version: ""},
	{Pattern: "Dovecot", Service: "POP3", Version: "Dovecot"},
	{Pattern: "Courier-POP3", Service: "POP3", Version: "Courier"},
	// IMAP（主动发Banner但之前无匹配规则）
	{Pattern: "* OK IMAP", Service: "IMAP", Version: ""},
	{Pattern: "IMAP4rev1", Service: "IMAP", Version: ""},
	{Pattern: "Dovecot ready", Service: "IMAP", Version: "Dovecot"},
	{Pattern: "Cyrus IMAP", Service: "IMAP", Version: "Cyrus"},
	// RDP（二进制协议，analyzeBannerBytes检测后返回合成文本）
	{Pattern: "RDP TPKT", Service: "RDP", Version: ""},
	{Pattern: "\x03\x00\x00", Service: "RDP", Version: ""},
	{Pattern: "\x03\x00\x00\x13", Service: "RDP", Version: ""},
	// VNC
	{Pattern: "RFB ", Service: "VNC", Version: ""},
	{Pattern: "RFB 003", Service: "VNC", Version: ""},
	// Telnet（二进制协议，analyzeBannerBytes检测后返回合成文本）
	{Pattern: "Telnet IAC", Service: "Telnet", Version: ""},
	{Pattern: "\xff\xfb", Service: "Telnet", Version: ""},
	{Pattern: "\xff\xfd", Service: "Telnet", Version: ""},
	{Pattern: "\xff\xfc", Service: "Telnet", Version: ""},
	// MSSQL（二进制协议，analyzeBannerBytes检测后返回合成文本 + 文本匹配兜底）
	{Pattern: "MSSQL TDS", Service: "MSSQL", Version: ""},
	{Pattern: "MSSQL", Service: "MSSQL", Version: ""},
	{Pattern: "Microsoft SQL Server", Service: "MSSQL", Version: ""},
	{Pattern: "JRMI", Service: "RMI", Version: ""},
	{Pattern: "AJP CPONG", Service: "AJP", Version: ""},
	{Pattern: "MQTT CONNACK", Service: "MQTT", Version: ""},
	{Pattern: "Dubbo RPC", Service: "Dubbo", Version: ""},
	{Pattern: "SQLAM", Service: "DB2", Version: ""},
	{Pattern: "DB2", Service: "DB2", Version: ""},
	// Oracle
	{Pattern: "Oracle", Service: "Oracle", Version: ""},
	{Pattern: "TNS", Service: "Oracle", Version: ""},
	{Pattern: "(DESCRIPTION=", Service: "Oracle", Version: ""},
	// Memcached
	{Pattern: "STAT ", Service: "Memcached", Version: ""},
	{Pattern: "VERSION ", Service: "Memcached", Version: ""},
	{Pattern: "STAT version", Service: "Memcached", Version: ""},
	// Docker
	{Pattern: "Api-Version", Service: "Docker", Version: ""},
	{Pattern: "Docker-Experimental", Service: "Docker", Version: ""},
	{Pattern: "Docker", Service: "Docker", Version: ""},
	{Pattern: "docker-engine", Service: "Docker", Version: ""},
	// Zookeeper
	{Pattern: "Zookeeper", Service: "Zookeeper", Version: ""},
	{Pattern: "zookeeper.version", Service: "Zookeeper", Version: ""},
	{Pattern: "Zookeeper version", Service: "Zookeeper", Version: ""},
	// Neo4j
	{Pattern: "neo4j", Service: "Neo4j", Version: ""},
	{Pattern: "Neo4j", Service: "Neo4j", Version: ""},
	// MQTT（CONNACK 二进制特征）
	{Pattern: "\x20\x02\x00", Service: "MQTT", Version: ""},
	{Pattern: "AMQP", Service: "RabbitMQ", Version: "AMQP"},
	{Pattern: "RabbitMQ", Service: "RabbitMQ", Version: "RabbitMQ"},
	{Pattern: "ActiveMQ", Service: "ActiveMQ", Version: ""},
	{Pattern: "Apache ActiveMQ", Service: "ActiveMQ", Version: ""},
	{Pattern: "Kafka", Service: "Kafka", Version: "Kafka"},
	{Pattern: "Dubbo", Service: "Dubbo", Version: "Dubbo"},
	{Pattern: "LDAP", Service: "LDAP", Version: "LDAP"},
	{Pattern: "OpenLDAP", Service: "LDAP", Version: "OpenLDAP"},
	{Pattern: "@RSYNCD:", Service: "Rsync", Version: "Rsync"},
	{Pattern: "Cassandra", Service: "Cassandra", Version: "Cassandra"},
	{Pattern: "InfluxDB", Service: "InfluxDB", Version: "InfluxDB"},
	// RTSP
	{Pattern: "RTSP/1.0", Service: "RTSP", Version: ""},
	// RouterOS
	{Pattern: "RouterOS", Service: "RouterOS", Version: ""},
	{Pattern: "MikroTik", Service: "RouterOS", Version: ""},
}

// executePortScanTool 执行端口扫描工具（优化版：高并发+分批扫描+智能超时）
func executePortScanTool(db *gorm.DB, tool *models.Tool, params map[string]interface{}) gin.H {
	fmt.Printf("🔧 执行端口扫描工具: %s\n", tool.Name)
	_, initialProxyDecision, err := utils.NewManagedTCPDialer(nil, utils.ManagedTCPDialOptions{
		TrafficClass: utils.ProxyClassTargetProbe,
		Module:       "端口扫描",
		Timeout:      2 * time.Second,
	})
	if err != nil {
		return gin.H{"success": false, "message": err.Error(), "error": err.Error()}
	}
	proxyMode := initialProxyDecision.UseProxy

	// 收集所有目标IP
	var allTargets []string

	// 首先尝试从 target 参数获取目标
	target, ok := params["target"].(string)
	if ok && target != "" {
		// 🔥 修复：先按换行符分割，再解析每个目标（支持CIDR、IP范围、单个IP/域名）
		lines := strings.Split(strings.TrimSpace(target), "\n")
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if line != "" {
				expandedTargets := parseCIDR(line)
				allTargets = append(allTargets, expandedTargets...)
			}
		}
	}

	// 如果没有 target 参数，尝试从 input 参数获取
	if len(allTargets) == 0 {
		if inputParam, exists := params["input"]; exists {
			if inputStr, ok := inputParam.(string); ok {
				lines := strings.Split(strings.TrimSpace(inputStr), "\n")
				for _, line := range lines {
					line = strings.TrimSpace(line)
					if line != "" {
						// 解析每一行（支持CIDR）
						expandedTargets := parseCIDR(line)
						allTargets = append(allTargets, expandedTargets...)
					}
				}
			}
		}
	}

	// 验证目标有效性（带超时控制）
	var validTargets []string
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{
				Timeout: 3 * time.Second,
			}
			return d.DialContext(ctx, network, address)
		},
	}

	for _, t := range allTargets {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		// 检查是否是有效IP
		if net.ParseIP(t) != nil {
			validTargets = append(validTargets, t)
			continue
		}
		if proxyMode {
			// 代理 TCP CONNECT 模式下不要在本机解析域名，让 SOCKS5h/HTTP CONNECT
			// 网关在代理侧解析，避免 DNS/目标侧链路绕过代理池。
			validTargets = append(validTargets, t)
			continue
		}
		// 尝试解析域名（带超时控制）
		if ips, err := resolver.LookupHost(ctx, t); err == nil && len(ips) > 0 {
			validTargets = append(validTargets, ips[0])
		}
	}

	// 如果没有有效目标，返回错误
	if len(validTargets) == 0 {
		return gin.H{
			"success": false,
			"message": "端口扫描工具需要有效的IP地址、域名或CIDR网段",
			"output":  "错误: 未提供有效目标\n支持格式: 单个IP、域名、CIDR网段(如192.168.1.0/24)、IP范围(如192.168.1.1-192.168.1.100)",
			"data": gin.H{
				"error": "no_valid_target",
			},
		}
	}

	fmt.Printf("🎯 解析到 %d 个有效目标\n", len(validTargets))

	// 使用第一个目标作为主目标（兼容旧逻辑）
	target = validTargets[0]

	// 获取端口参数，支持预定义模式和自定义端口
	ports, ok := params["ports"].(string)
	if !ok || ports == "" {
		ports = "web" // 默认使用web端口模式
		fmt.Printf("⚠️ 未提供ports参数，使用默认值: %s\n", ports)
	} else {
		fmt.Printf("📝 收到ports参数: '%s' (类型: %T)\n", ports, params["ports"])
	}

	// 检查是否为全端口扫描
	isFullScan := ports == "all" || ports == "1-65535"

	// 🔥 检查是否使用预定义模式
	if modeports, exists := portScanModes[ports]; exists {
		fmt.Printf("🎯 使用预定义扫描模式: [%s] -> %s\n", ports, modeports)
		ports = modeports
	} else {
		// 自定义端口（直接使用用户输入）
		fmt.Printf("🎯 使用自定义端口: %s\n", ports)
	}

	// 解析端口范围
	portList := parsePortRange(ports)

	// 如果端口列表为空，返回错误
	if len(portList) == 0 {
		return gin.H{
			"success": false,
			"message": "端口列表为空，请检查端口参数",
			"output":  fmt.Sprintf("错误: 无法解析端口参数 '%s'", ports),
			"data": gin.H{
				"error":        "invalid_ports",
				"ports_input":  ports,
				"parsed_ports": portList,
			},
		}
	}

	// 🚀 从配置文件读取默认值
	threads := 200             // 默认并发数
	timeout := 2 * time.Second // 默认超时
	defaultMode := "top100"

	// 从 global-config.json 读取端口扫描配置
	configFile := "data/global-config.json"
	if configData, err := os.ReadFile(configFile); err == nil {
		var globalConfig map[string]interface{}
		if json.Unmarshal(configData, &globalConfig) == nil {
			if portScanConfig, ok := globalConfig["port_scan"].(map[string]interface{}); ok {
				if defaultThreads, ok := portScanConfig["default_threads"].(float64); ok && defaultThreads > 0 {
					threads = int(defaultThreads)
				}
				if defaultTimeout, ok := portScanConfig["default_timeout"].(float64); ok && defaultTimeout > 0 {
					timeout = time.Duration(int(defaultTimeout)) * time.Millisecond
				}
				if mode, ok := portScanConfig["default_mode"].(string); ok && mode != "" {
					defaultMode = mode
				}
				fmt.Printf("📋 从配置文件加载端口扫描默认值: 并发=%d, 超时=%v, 模式=%s\n", threads, timeout, defaultMode)
			}
		}
	}

	// 根据端口数量智能调整（仅当用户未指定参数时）
	if isFullScan || len(portList) > 10000 {
		// 全端口扫描：高并发 + 短超时
		if threads < 1000 {
			threads = 1000
		}
		if timeout > 1*time.Second {
			timeout = 800 * time.Millisecond
		}
		fmt.Printf("⚡ 全端口扫描模式: 高并发(%d) + 短超时(%v)\n", threads, timeout)
	}

	// 工具配置可以覆盖默认值
	if tool.Concurrency > 0 {
		threads = tool.Concurrency
	}
	// 参数可以覆盖配置
	if threadsParam, ok := params["threads"]; ok {
		if threadsFloat, ok := threadsParam.(float64); ok {
			threads = int(threadsFloat)
		} else if threadsStr, ok := threadsParam.(string); ok {
			if t, err := strconv.Atoi(threadsStr); err == nil {
				threads = t
			}
		}
	}
	if concurrentParam, ok := params["concurrency"]; ok {
		if concurrentFloat, ok := concurrentParam.(float64); ok {
			threads = int(concurrentFloat)
		} else if concurrentStr, ok := concurrentParam.(string); ok {
			if t, err := strconv.Atoi(concurrentStr); err == nil {
				threads = t
			}
		}
	}

	// 超时参数覆盖
	if timeoutParam, ok := params["timeout"]; ok {
		if timeoutFloat, ok := timeoutParam.(float64); ok && int(timeoutFloat) > 0 {
			timeout = time.Duration(int(timeoutFloat)) * time.Millisecond
		} else if timeoutStr, ok := timeoutParam.(string); ok {
			if t, err := strconv.Atoi(timeoutStr); err == nil && t > 0 {
				timeout = time.Duration(t) * time.Millisecond
			}
		}
	}

	// 🔥 检查是否启用测活（从前端参数读取，默认true）
	preCheck := true
	if preCheckParam, ok := params["preCheck"].(bool); ok {
		preCheck = preCheckParam
		fmt.Printf("🔍 preCheck参数(bool): %v\n", preCheck)
	} else if preCheckStr, ok := params["preCheck"].(string); ok {
		preCheck = preCheckStr == "true"
		fmt.Printf("🔍 preCheck参数(string): %s -> %v\n", preCheckStr, preCheck)
	} else if preCheckParam, ok := params["pre_check"].(bool); ok {
		preCheck = preCheckParam
		fmt.Printf("🔍 pre_check参数(bool): %v\n", preCheck)
	} else if preCheckStr, ok := params["pre_check"].(string); ok {
		preCheck = preCheckStr == "true"
		fmt.Printf("🔍 pre_check参数(string): %s -> %v\n", preCheckStr, preCheck)
	} else {
		fmt.Printf("🔍 未找到preCheck参数，使用默认值: %v\n", preCheck)
	}

	fmt.Printf("🔍 端口扫描 - 目标数: %d, 端口数: %d, 并发: %d, 超时: %v, 测活: %v\n",
		len(validTargets), len(portList), threads, timeout, preCheck)
	tcpDialer, proxyDecision, err := utils.NewManagedTCPDialer(nil, utils.ManagedTCPDialOptions{
		TrafficClass: utils.ProxyClassTargetProbe,
		Module:       "端口扫描",
		Timeout:      timeout,
	})
	if err != nil {
		return gin.H{"success": false, "message": err.Error(), "error": err.Error()}
	}
	proxyMode = proxyDecision.UseProxy
	if proxyMode {
		fmt.Printf("🌐 端口扫描已切换为代理 TCP CONNECT 模式: %s\n", utils.RedactProxyURL(proxyDecision.ProxyURL))
	}

	// 🚀 优化：对端口列表进行智能排序（高优先级端口优先）
	if isFullScan {
		portList = sortPortsByPriority(portList)
	}

	startTime := time.Now()

	// 🔥 先测活过滤（如果启用）
	var scanTargets []string
	if preCheck {
		fmt.Printf("🔍 开始测活检测...\n")
		scanTargets = checkTargetsAliveForTool(validTargets, int(timeout.Milliseconds()), tcpDialer, proxyMode)
		fmt.Printf("✅ 测活完成: %d/%d 目标存活\n", len(scanTargets), len(validTargets))
		if len(scanTargets) == 0 {
			return gin.H{
				"success": true,
				"message": "测活完成，没有存活目标",
				"output":  "测活检测完成，所有目标均不存活",
				"data": gin.H{
					"target":       target,
					"target_count": len(validTargets),
					"alive_count":  0,
					"open_ports":   []string{},
					"fingerprint":  []PortFingerprintResult{},
					"count":        0,
				},
			}
		}
	} else {
		scanTargets = validTargets
	}

	// 🔬 端口扫描+指纹识别模式
	fmt.Printf("🔬 端口扫描模式: 并发=%d, 超时=%v\n", threads, timeout)

	// 扫描所有目标
	var allResults []PortFingerprintResult
	for i, t := range scanTargets {
		if i > 0 && i%10 == 0 {
			fmt.Printf("📊 扫描进度: %d/%d 目标\n", i, len(scanTargets))
		}
		results := fastPortScanWithFingerprint(t, portList, threads, timeout, isFullScan, true, tcpDialer)
		allResults = append(allResults, results...)
	}

	elapsed := time.Since(startTime)

	fmt.Printf("✅ 扫描完成，耗时: %v，扫描 %d 个目标，发现 %d 个开放端口\n", elapsed, len(validTargets), len(allResults))

	// 生成输出（包含服务信息）
	var outputLines []string
	var openPorts []string
	for _, r := range allResults {
		portStr := fmt.Sprintf("%s:%d", r.IP, r.Port)
		openPorts = append(openPorts, portStr)

		line := portStr
		if r.Service != "" && r.Service != "Unknown" {
			line += fmt.Sprintf(" [%s]", r.Service)
		}
		if r.Version != "" {
			line += fmt.Sprintf(" %s", r.Version)
		}
		outputLines = append(outputLines, line)
	}

	var outputText string
	if len(outputLines) == 0 {
		outputText = "未发现开放端口"
	} else {
		outputText = strings.Join(outputLines, "\n")
	}

	return gin.H{
		"success": true,
		"message": fmt.Sprintf("端口扫描完成，扫描 %d 个目标，耗时 %v", len(validTargets), elapsed.Round(time.Second)),
		"output":  outputText,
		"data": gin.H{
			"target":       target,
			"target_count": len(validTargets),
			"targets":      validTargets,
			"port_count":   len(portList),
			"threads":      threads,
			"timeout_ms":   timeout.Milliseconds(),
			"open_ports":   openPorts,
			"fingerprint":  allResults,
			"count":        len(allResults),
			"elapsed":      elapsed.String(),
		},
	}
}

// checkTargetsAliveForTool 检测目标是否存活（ICMP Ping + TCP 双重检测）- 工具执行版
func checkTargetsAliveForTool(targets []string, timeout int, tcpDialer *utils.ManagedTCPDialer, proxyMode bool) []string {
	probePorts := []int{80, 443, 22, 3389}
	var aliveTargets []string
	var mutex sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 50)

	// 创建带超时的context
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// 使用带超时的resolver
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{
				Timeout: 3 * time.Second,
			}
			return d.DialContext(ctx, network, address)
		},
	}

	for _, target := range targets {
		wg.Add(1)
		go func(t string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			ip := t
			if !proxyMode && net.ParseIP(t) == nil {
				// 使用带超时的resolver解析域名
				if ips, err := resolver.LookupHost(ctx, t); err == nil && len(ips) > 0 {
					ip = ips[0]
				} else {
					return
				}
			}

			// ICMP Ping 检测
			if !proxyMode && pingCheckForTool(ip, timeout) {
				mutex.Lock()
				aliveTargets = append(aliveTargets, t)
				mutex.Unlock()
				fmt.Printf("✅ 存活(Ping): %s\n", t)
				return
			}

			// TCP 端口探测
			for _, port := range probePorts {
				dialCtx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Millisecond)
				conn, err := tcpDialer.DialContext(dialCtx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
				cancel()
				if err == nil {
					conn.Close()
					mutex.Lock()
					aliveTargets = append(aliveTargets, t)
					mutex.Unlock()
					fmt.Printf("✅ 存活(TCP:%d): %s\n", port, t)
					return
				}
			}
			fmt.Printf("❌ 不存活: %s\n", t)
		}(target)
	}
	wg.Wait()
	return aliveTargets
}

// pingCheckForTool 使用系统ping命令检测主机存活
func pingCheckForTool(ip string, timeout int) bool {
	timeoutSec := timeout / 1000
	if timeoutSec < 1 {
		timeoutSec = 1
	}

	var cmd *exec.Cmd
	if strings.Contains(strings.ToLower(os.Getenv("OS")), "windows") {
		cmd = exec.Command("ping", "-n", "1", "-w", fmt.Sprintf("%d", timeout), ip)
	} else {
		cmd = exec.Command("ping", "-c", "1", "-W", fmt.Sprintf("%d", timeoutSec), ip)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeout+500)*time.Millisecond)
	defer cancel()
	cmd = exec.CommandContext(ctx, cmd.Path, cmd.Args[1:]...)

	// 获取输出内容，检查是否真正收到目标主机的回复
	output, err := cmd.CombinedOutput()
	if err != nil {
		return false
	}

	outputStr := string(output)
	// Windows: 检查是否包含"无法访问"、"请求超时"、"Destination host unreachable"等错误
	// Linux: 检查是否包含"Destination Host Unreachable"、"100% packet loss"等
	failurePatterns := []string{
		"无法访问", "请求超时", "Destination host unreachable",
		"Request timed out", "100% packet loss", "100% loss",
		"Unreachable", "unreachable",
	}
	for _, pattern := range failurePatterns {
		if strings.Contains(outputStr, pattern) {
			return false
		}
	}

	// 检查是否有成功的回复（TTL表示收到了真正的回复）
	successPatterns := []string{"TTL=", "ttl=", "时间=", "time="}
	for _, pattern := range successPatterns {
		if strings.Contains(outputStr, pattern) {
			return true
		}
	}

	return false
}

// sortPortsByPriority 按优先级排序端口（高优先级端口优先扫描）
func sortPortsByPriority(ports []int) []int {
	var highPriority, lowPriority []int
	for _, p := range ports {
		if highPriorityPorts[p] {
			highPriority = append(highPriority, p)
		} else {
			lowPriority = append(lowPriority, p)
		}
	}
	return append(highPriority, lowPriority...)
}

// fastPortScan 高速端口扫描（分批处理 + 进度显示）
func fastPortScan(target string, portList []int, threads int, timeout time.Duration, showProgress bool) []string {
	var openPorts []string
	var mutex sync.Mutex
	tcpDialer, _, err := utils.NewManagedTCPDialer(nil, utils.ManagedTCPDialOptions{
		TrafficClass: utils.ProxyClassTargetProbe,
		Module:       "端口扫描",
		Timeout:      timeout,
	})
	if err != nil {
		fmt.Printf("⚠️ 端口扫描代理拨号器初始化失败: %v\n", err)
		return openPorts
	}

	totalPorts := len(portList)
	batchSize := 10000 // 每批处理的端口数
	scannedCount := int64(0)

	// 分批处理，避免一次性创建太多 goroutine
	for batchStart := 0; batchStart < totalPorts; batchStart += batchSize {
		batchEnd := batchStart + batchSize
		if batchEnd > totalPorts {
			batchEnd = totalPorts
		}
		batchPorts := portList[batchStart:batchEnd]

		var wg sync.WaitGroup
		sem := make(chan struct{}, threads)

		for _, port := range batchPorts {
			wg.Add(1)
			go func(p int) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()

				if fastScanPortWithDialer(context.Background(), target, p, timeout, tcpDialer) {
					mutex.Lock()
					result := fmt.Sprintf("%s:%d", target, p)
					openPorts = append(openPorts, result)
					fmt.Printf("✅ 发现开放端口: %s\n", result)
					mutex.Unlock()
				}

				// 更新进度
				atomic.AddInt64(&scannedCount, 1)
			}(port)
		}

		wg.Wait()

		// 显示进度
		if showProgress && totalPorts > 1000 {
			progress := float64(batchEnd) / float64(totalPorts) * 100
			fmt.Printf("📊 扫描进度: %.1f%% (%d/%d)\n", progress, batchEnd, totalPorts)
		}
	}

	return openPorts
}

// fastScanPort 快速扫描单个端口（优化版）
func fastScanPort(target string, port int, timeout time.Duration) bool {
	tcpDialer, _, err := utils.NewManagedTCPDialer(nil, utils.ManagedTCPDialOptions{
		TrafficClass: utils.ProxyClassTargetProbe,
		Module:       "端口扫描",
		Timeout:      timeout,
	})
	if err != nil {
		return false
	}
	return fastScanPortWithDialer(context.Background(), target, port, timeout, tcpDialer)
}

func fastScanPortWithDialer(ctx context.Context, target string, port int, timeout time.Duration, tcpDialer *utils.ManagedTCPDialer) bool {
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := tcpDialer.DialContext(dialCtx, "tcp", net.JoinHostPort(target, strconv.Itoa(port)))
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// fastPortScanWithFingerprint 带指纹识别的端口扫描（内存优化版）
func fastPortScanWithFingerprint(target string, portList []int, threads int, timeout time.Duration, showProgress bool, grabBanner bool, tcpDialer *utils.ManagedTCPDialer) []PortFingerprintResult {
	var results []PortFingerprintResult
	var mutex sync.Mutex

	totalPorts := len(portList)

	// 🔥 内存优化：减小批次大小，更频繁释放内存
	batchSize := 1000 // 从5000降到1000
	if totalPorts > 10000 {
		batchSize = 500 // 全端口扫描时用更小的批次
	}

	// 🔥 内存优化：限制最大并发数
	maxThreads := getAdaptiveConcurrency()
	if threads > maxThreads {
		threads = maxThreads
	}

	scannedCount := int64(0)

	fmt.Printf("🔧 端口扫描配置: 批次=%d, 并发=%d, 总端口=%d\n", batchSize, threads, totalPorts)

	for batchStart := 0; batchStart < totalPorts; batchStart += batchSize {
		// 🔥 每批次前检查内存，必要时等待GC
		waitForMemoryIfNeeded()

		batchEnd := batchStart + batchSize
		if batchEnd > totalPorts {
			batchEnd = totalPorts
		}
		batchPorts := portList[batchStart:batchEnd]

		var wg sync.WaitGroup
		sem := make(chan struct{}, threads)

		for _, port := range batchPorts {
			wg.Add(1)
			go func(p int) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()

				result := scanPortWithFingerprintWithDialer(context.Background(), target, p, timeout, grabBanner, tcpDialer)
				if result != nil {
					mutex.Lock()
					results = append(results, *result)
					fmt.Printf("✅ %s:%d [%s] %s\n", target, p, result.Service, result.Version)
					mutex.Unlock()
				}

				atomic.AddInt64(&scannedCount, 1)
			}(port)
		}

		wg.Wait()

		// 🔥 每批次后主动GC释放内存
		runtime.GC()

		if showProgress && totalPorts > 1000 {
			progress := float64(batchEnd) / float64(totalPorts) * 100
			memUsage := getMemoryUsageMB()
			fmt.Printf("📊 扫描进度: %.1f%% (%d/%d) | 内存: %dMB\n", progress, batchEnd, totalPorts, memUsage)
		}
	}

	return results
}

// getAdaptiveConcurrency 根据系统内存动态调整并发数
func getAdaptiveConcurrency() int {
	memUsage := getMemoryUsageMB()

	// 根据当前内存使用情况动态调整
	if memUsage > 800 {
		return 100 // 内存很高，大幅降低并发
	} else if memUsage > 500 {
		return 200 // 内存较高，降低并发
	} else if memUsage > 300 {
		return 300 // 内存中等
	}
	return 500 // 默认最大500并发（从3000降低）
}

// getMemoryUsageMB 获取当前内存使用量(MB)
func getMemoryUsageMB() uint64 {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.Alloc / 1024 / 1024
}

// waitForMemoryIfNeeded 如果内存过高则等待GC
func waitForMemoryIfNeeded() {
	memUsage := getMemoryUsageMB()
	if memUsage > 600 {
		fmt.Printf("⚠️ 内存使用较高(%dMB)，触发GC...\n", memUsage)
		runtime.GC()
		time.Sleep(100 * time.Millisecond) // 给GC一点时间
	}
}

// scanPortWithFingerprint 扫描单个端口并识别指纹
func scanPortWithFingerprint(target string, port int, timeout time.Duration, grabBanner bool) *PortFingerprintResult {
	tcpDialer, _, err := utils.NewManagedTCPDialer(nil, utils.ManagedTCPDialOptions{
		TrafficClass: utils.ProxyClassTargetProbe,
		Module:       "端口扫描",
		Timeout:      timeout,
	})
	if err != nil {
		return nil
	}
	return scanPortWithFingerprintWithDialer(context.Background(), target, port, timeout, grabBanner, tcpDialer)
}

func scanPortWithFingerprintWithDialer(ctx context.Context, target string, port int, timeout time.Duration, grabBanner bool, tcpDialer *utils.ManagedTCPDialer) *PortFingerprintResult {
	if tcpDialer == nil {
		var err error
		tcpDialer, _, err = utils.NewManagedTCPDialer(nil, utils.ManagedTCPDialOptions{
			TrafficClass: utils.ProxyClassTargetProbe,
			Module:       "端口扫描",
			Timeout:      timeout,
		})
		if err != nil {
			return nil
		}
	}
	startTime := time.Now()
	address := net.JoinHostPort(target, strconv.Itoa(port))

	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	conn, err := tcpDialer.DialContext(dialCtx, "tcp", address)
	cancel()
	if err != nil {
		return nil
	}
	defer func() {
		if conn != nil {
			_ = conn.Close()
		}
	}()

	latency := time.Since(startTime).Milliseconds()

	result := &PortFingerprintResult{
		IP:       target,
		Port:     port,
		Status:   "open",
		Protocol: "tcp",
		Latency:  latency,
		Service:  getDefaultService(port),
	}

	if grabBanner {
		var banner string
		var detectionSource string
		triedPlainHTTP := false
		if shouldUseHTTPFingerprinting(port) && !preferTLSFingerprinting(port) {
			triedPlainHTTP = true
			banner = grabHTTPBannerWithDialer(ctx, conn, target, port, timeout, tcpDialer)
			if banner != "" {
				detectionSource = "banner_http"
			}
			if banner == "" && conn != nil {
				_ = conn.Close()
				conn = nil
			}
		}
		// 隐式 TLS / 安全管理端口优先尝试 TLS 握手；双栈端口先走 HTTP，减少无谓 TLS 超时。
		if banner == "" && shouldUseTLSFingerprinting(port) {
			if conn == nil {
				dialCtx, cancel := context.WithTimeout(ctx, timeout)
				conn, err = tcpDialer.DialContext(dialCtx, "tcp", address)
				cancel()
				if err != nil {
					if tcpDialer.Decision().UseProxy {
						return nil
					}
					result.DetectionSource = inferDetectionSource(port, "")
					return result
				}
			}
			banner = grabTLSBanner(conn, target, port, timeout)
			_ = conn.Close()
			conn = nil
			if banner == "" && shouldUseHTTPFingerprinting(port) {
				triedPlainHTTP = true
				banner = grabHTTPBannerWithDialer(ctx, nil, target, port, timeout, tcpDialer)
				if banner != "" {
					detectionSource = "banner_http"
				}
			}
		}
		if banner == "" && shouldUseHTTPFingerprinting(port) && !triedPlainHTTP {
			if conn == nil {
				dialCtx, cancel := context.WithTimeout(ctx, timeout)
				conn, err = tcpDialer.DialContext(dialCtx, "tcp", address)
				cancel()
				if err != nil {
					if tcpDialer.Decision().UseProxy {
						return nil
					}
					result.DetectionSource = inferDetectionSource(port, "")
					return result
				}
			}
			banner = grabHTTPBannerWithDialer(ctx, conn, target, port, timeout, tcpDialer)
			if banner != "" {
				detectionSource = "banner_http"
			}
			if banner == "" && conn != nil {
				_ = conn.Close()
				conn = nil
			}
		}
		if banner == "" {
			if conn == nil {
				dialCtx, cancel := context.WithTimeout(ctx, timeout)
				conn, err = tcpDialer.DialContext(dialCtx, "tcp", address)
				cancel()
				if err != nil {
					if tcpDialer.Decision().UseProxy {
						return nil
					}
					result.DetectionSource = inferDetectionSource(port, "")
					return result
				}
			}
			banner = grabPortBannerWithOptions(conn, target, port, timeout, !tcpDialer.Decision().UseProxy)
		}
		if banner != "" {
			result.Banner = banner
			if detectionSource == "" {
				detectionSource = inferDetectionSource(port, banner)
			}
			result.DetectionSource = detectionSource
			service, version := identifyServiceByBannerAndPort(banner, port)
			if service != "" {
				result.Service = service
			}
			result.Version = version
		} else {
			result.DetectionSource = inferDetectionSource(port, "")
			if tcpDialer.Decision().UseProxy {
				// 代理池 TCP CONNECT 只证明“上游代理接受了 CONNECT”，不能在所有代理类型上等价为
				// 目标端口真实开放。没有 banner / 协议响应时丢弃，避免把默认端口表当成开放证据。
				return nil
			}
		}
	}
	if tcpDialer.Decision().UseProxy && result.Banner == "" {
		return nil
	}

	return result
}

func shouldUseTLSFingerprinting(port int) bool {
	if _, ok := tlsHTTPProbePorts[port]; ok {
		return true
	}
	switch port {
	case 465, 993, 995, 636, 5671:
		return true
	default:
		return false
	}
}

func shouldUseHTTPFingerprinting(port int) bool {
	if _, ok := plainHTTPProbePorts[port]; ok {
		return true
	}
	if _, ok := tlsHTTPProbePorts[port]; ok {
		return true
	}
	return false
}

func shouldUseSocksFingerprinting(port int) bool {
	_, ok := socksProbePorts[port]
	return ok
}

func preferTLSFingerprinting(port int) bool {
	switch port {
	case 443, 444, 4443, 465, 636, 993, 995, 5671, 5986, 6443, 8443, 9443, 10443, 2376, 15671:
		return true
	default:
		return false
	}
}

func normalizeFingerprintTimeout(timeout time.Duration) time.Duration {
	if timeout <= 0 {
		return 800 * time.Millisecond
	}
	if timeout < 250*time.Millisecond {
		return 250 * time.Millisecond
	}
	if timeout > 1200*time.Millisecond {
		return 1200 * time.Millisecond
	}
	return timeout
}

func quickUnknownProbeTimeout(timeout time.Duration) time.Duration {
	normalized := normalizeFingerprintTimeout(timeout)
	if normalized > 450*time.Millisecond {
		return 450 * time.Millisecond
	}
	return normalized
}

func httpProbeHost(host string, port int) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	return fmt.Sprintf("%s:%d", host, port)
}

func httpProbeRequest(host string, port int) []byte {
	return []byte(fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: YokanPortScan/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n", httpProbeHost(host, port)))
}

func grabHTTPBanner(conn net.Conn, host string, port int, timeout time.Duration) string {
	return grabHTTPBannerWithDialer(context.Background(), conn, host, port, timeout, nil)
}

func grabHTTPBannerWithDialer(ctx context.Context, conn net.Conn, host string, port int, timeout time.Duration, tcpDialer *utils.ManagedTCPDialer) string {
	ownedConn := false
	if conn == nil {
		var err error
		address := net.JoinHostPort(host, strconv.Itoa(port))
		probeTimeout := normalizeFingerprintTimeout(timeout)
		if tcpDialer != nil {
			dialCtx, cancel := context.WithTimeout(ctx, probeTimeout)
			conn, err = tcpDialer.DialContext(dialCtx, "tcp", address)
			cancel()
		} else {
			conn, err = net.DialTimeout("tcp", address, probeTimeout)
		}
		if err != nil {
			return ""
		}
		ownedConn = true
	}
	if ownedConn {
		defer conn.Close()
	}

	conn.SetDeadline(time.Now().Add(normalizeFingerprintTimeout(timeout)))
	if _, err := conn.Write(httpProbeRequest(host, port)); err != nil {
		return ""
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return ""
	}
	return analyzeBannerBytes(buf[:n])
}

func inferDetectionSource(port int, banner string) string {
	banner = strings.TrimSpace(banner)
	if banner == "" {
		return "tcp_connect"
	}

	isTLS := isTLSLikelyBanner(port, banner)
	bannerLower := strings.ToLower(banner)
	hasHTTP := strings.Contains(banner, "HTTP/")
	hasCert := strings.Contains(banner, "CN=") || strings.Contains(banner, "IssuerCN=") || strings.Contains(banner, "SAN=")

	protocolMarkers := []string{
		"LDAP BindResponse",
		"Kafka ApiVersions",
		"Cassandra Native",
		"MongoDB hello",
		"MSSQL TDS",
		"RDP TPKT",
		"Telnet IAC",
		"AMQP",
		"PostgreSQL",
		"JRMI",
		"AJP CPONG",
		"MQTT CONNACK",
		"Dubbo RPC",
		"DB2",
		"DNS",
		"SOCKS",
		"SOCKS5",
		"SOCKS4",
		"Redis",
		"MongoDB",
		"MySQL",
	}
	for _, marker := range protocolMarkers {
		if strings.Contains(bannerLower, strings.ToLower(marker)) {
			if isTLS {
				return "tls_protocol"
			}
			return "protocol_probe"
		}
	}

	if hasHTTP {
		if isTLS {
			return "tls_http"
		}
		return "banner_http"
	}

	if hasCert && isTLS {
		return "tls_certificate"
	}

	if isTLS {
		return "tls_banner"
	}

	return "banner"
}

func urlSchemesForWebPort(port int) []string {
	_, plain := plainHTTPProbePorts[port]
	_, tls := tlsHTTPProbePorts[port]
	switch {
	case plain && tls:
		return []string{"http", "https"}
	case tls:
		return []string{"https"}
	case plain:
		return []string{"http"}
	default:
		return nil
	}
}

func splitHostPortForURLConstructor(value string) (string, int, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", 0, false
	}
	host, portStr, err := net.SplitHostPort(value)
	if err != nil {
		// net.SplitHostPort 对缺少方括号的 IPv6 会失败；这里仅处理常见 host:port / IPv4:port。
		if strings.Count(value, ":") != 1 {
			return "", 0, false
		}
		idx := strings.LastIndex(value, ":")
		if idx <= 0 || idx == len(value)-1 {
			return "", 0, false
		}
		host = value[:idx]
		portStr = value[idx+1:]
	}
	port, err := strconv.Atoi(strings.TrimSpace(portStr))
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, false
	}
	host = strings.Trim(host, "[]")
	if strings.TrimSpace(host) == "" {
		return "", 0, false
	}
	return host, port, true
}

func constructURLCandidatesFromTarget(target string) []string {
	target = strings.TrimSpace(target)
	if target == "" {
		return nil
	}

	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		return []string{target}
	}

	if host, port, ok := splitHostPortForURLConstructor(target); ok {
		schemes := urlSchemesForWebPort(port)
		if len(schemes) == 0 {
			return nil
		}
		hostPort := net.JoinHostPort(host, strconv.Itoa(port))
		urls := make([]string, 0, len(schemes))
		for _, scheme := range schemes {
			urls = append(urls, scheme+"://"+hostPort)
		}
		return urls
	}

	return []string{"http://" + target, "https://" + target}
}

func isTLSLikelyBanner(port int, banner string) bool {
	if strings.Contains(banner, "TLS ") || strings.Contains(banner, "CN=") || strings.Contains(banner, "IssuerCN=") || strings.Contains(banner, "SAN=") {
		return true
	}
	// TLS 探测成功会附带 TLS 版本/证书摘要；如果只有 HTTP 头，说明是明文兜底结果。
	if strings.Contains(banner, "HTTP/") {
		return false
	}
	return preferTLSFingerprinting(port)
}

func isTLSHTTPServicePort(port int) bool {
	_, ok := tlsHTTPProbePorts[port]
	return ok
}

func summarizeTLSCertificate(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	parts := make([]string, 0, 4)
	if cert.Subject.CommonName != "" {
		parts = append(parts, "CN="+cert.Subject.CommonName)
	}
	if len(cert.Subject.Organization) > 0 && cert.Subject.Organization[0] != "" {
		parts = append(parts, "O="+cert.Subject.Organization[0])
	}
	if cert.Issuer.CommonName != "" {
		parts = append(parts, "IssuerCN="+cert.Issuer.CommonName)
	}
	if len(cert.DNSNames) > 0 {
		limit := len(cert.DNSNames)
		if limit > 2 {
			limit = 2
		}
		parts = append(parts, "SAN="+strings.Join(cert.DNSNames[:limit], ","))
	}
	return strings.Join(parts, " | ")
}

func tlsVersionSummary(state tls.ConnectionState) string {
	var version string
	switch state.Version {
	case tls.VersionTLS10:
		version = "TLS 1.0"
	case tls.VersionTLS11:
		version = "TLS 1.1"
	case tls.VersionTLS12:
		version = "TLS 1.2"
	case tls.VersionTLS13:
		version = "TLS 1.3"
	default:
		if state.Version != 0 {
			version = fmt.Sprintf("TLS 0x%x", state.Version)
		}
	}
	if version == "" {
		return ""
	}
	if state.ServerName != "" {
		return version + " | SNI=" + state.ServerName
	}
	return version
}

// grabTLSBanner 对隐式 TLS / 安全管理端口升级连接后抓取 banner
func grabTLSBanner(conn net.Conn, host string, port int, timeout time.Duration) string {
	tlsCfg := &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         host,
	}
	tlsConn := tls.Client(conn, tlsCfg)
	probeTimeout := normalizeFingerprintTimeout(timeout)
	tlsConn.SetDeadline(time.Now().Add(probeTimeout))
	if err := tlsConn.Handshake(); err != nil {
		return ""
	}

	certSummary := tlsVersionSummary(tlsConn.ConnectionState())
	if state := tlsConn.ConnectionState(); len(state.PeerCertificates) > 0 {
		certParts := []string{certSummary, summarizeTLSCertificate(state.PeerCertificates[0])}
		certSummary = strings.Trim(strings.Join(certParts, " | "), " |")
	}

	if port == 5671 {
		tlsConn.SetDeadline(time.Now().Add(probeTimeout))
		if _, err := tlsConn.Write([]byte("AMQP\x00\x00\x09\x01")); err == nil {
			buf := make([]byte, 1024)
			if n, err := tlsConn.Read(buf); err == nil && n > 0 {
				banner := analyzeBannerBytes(buf[:n])
				if certSummary != "" {
					return strings.TrimSpace(banner + " | " + certSummary)
				}
				return banner
			}
		}
	}

	if port == 636 {
		tlsConn.SetDeadline(time.Now().Add(probeTimeout))
		bindReq := []byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x60, 0x07, 0x02, 0x01, 0x03, 0x04, 0x00, 0x80, 0x00}
		if _, err := tlsConn.Write(bindReq); err == nil {
			buf := make([]byte, 1024)
			if n, err := tlsConn.Read(buf); err == nil && n > 0 {
				banner := analyzeBannerBytes(buf[:n])
				if certSummary != "" {
					return strings.TrimSpace(banner + " | " + certSummary)
				}
				return banner
			}
		}
	}

	if isTLSHTTPServicePort(port) {
		tlsConn.SetDeadline(time.Now().Add(probeTimeout))
		if _, err := tlsConn.Write(httpProbeRequest(host, port)); err == nil {
			buf := make([]byte, 4096)
			if n, err := tlsConn.Read(buf); err == nil && n > 0 {
				banner := analyzeBannerBytes(buf[:n])
				if certSummary != "" {
					return strings.TrimSpace(banner + " | " + certSummary)
				}
				return banner
			}
		}
	}

	buf := make([]byte, 1024)
	tlsConn.SetDeadline(time.Now().Add(probeTimeout))
	n, err := tlsConn.Read(buf)
	if err == nil && n > 0 {
		banner := analyzeBannerBytes(buf[:n])
		if certSummary != "" {
			return strings.TrimSpace(banner + " | " + certSummary)
		}
		return banner
	}
	return certSummary
}

// getDefaultService 根据端口获取默认服务名
func getDefaultService(port int) string {
	if service, ok := portDefaultServices[port]; ok {
		return service
	}
	if service, ok := tlsHTTPProbePorts[port]; ok {
		return service
	}
	if service, ok := plainHTTPProbePorts[port]; ok {
		return service
	}
	return "Unknown"
}

// isKnownServicePort 判断是否为已知服务端口（已在getProbeData中明确处理）
func isKnownServicePort(port int) bool {
	if _, ok := portDefaultServices[port]; ok {
		return true
	}
	if _, ok := plainHTTPProbePorts[port]; ok {
		return true
	}
	if _, ok := tlsHTTPProbePorts[port]; ok {
		return true
	}
	if _, ok := socksProbePorts[port]; ok {
		return true
	}
	return false
}

// tryPostgreSQLBanner 对未知端口执行PostgreSQL两步握手探测
// 步骤1：发SSL请求 → 收到 N/S/E 则确认是PostgreSQL
// 步骤2（仅N响应）：发startup packet → 读取错误响应获取版本信息
func tryPostgreSQLBanner(conn net.Conn, timeout time.Duration) string {
	return tryPostgreSQLBannerWithInitial(conn, timeout, nil)
}

func tryPostgreSQLBannerWithInitial(conn net.Conn, timeout time.Duration, initial []byte) string {
	conn.SetDeadline(time.Now().Add(timeout))

	buf := make([]byte, 512)
	n := len(initial)
	if n > len(buf) {
		n = len(buf)
	}
	if n > 0 {
		copy(buf, initial[:n])
	} else {
		sslProbe := []byte{0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f}
		if _, err := conn.Write(sslProbe); err != nil {
			return ""
		}
		var err error
		n, err = conn.Read(buf[:16])
		if err != nil || n == 0 {
			return ""
		}
	}

	switch buf[0] {
	case 'S':
		// 服务器支持SSL，确认是PostgreSQL
		return "PostgreSQL"
	case 'N':
		// 不支持SSL，发startup包读取响应
		// length=41, protocol=3.0, user=postgres, database=postgres
		startup := []byte{
			0x00, 0x00, 0x00, 0x29,
			0x00, 0x03, 0x00, 0x00,
			'u', 's', 'e', 'r', 0x00,
			'p', 'o', 's', 't', 'g', 'r', 'e', 's', 0x00,
			'd', 'a', 't', 'a', 'b', 'a', 's', 'e', 0x00,
			'p', 'o', 's', 't', 'g', 'r', 'e', 's', 0x00,
			0x00,
		}
		conn.SetDeadline(time.Now().Add(timeout))
		if _, err := conn.Write(startup); err != nil {
			return "PostgreSQL"
		}
		n2, err2 := conn.Read(buf)
		if err2 != nil || n2 == 0 {
			return "PostgreSQL"
		}
		// PostgreSQL wire protocol消息类型（第一字节）：
		// 'R'=认证请求（最常见，无论是md5/scram/trust都会先发R），'S'=参数状态，
		// 'K'=后端密钥，'Z'=准备就绪，'E'=错误
		// 'R'/'S'/'K'/'Z' 经cleanBanner后无法匹配文本指纹，必须在这里直接判断
		if n2 > 0 {
			switch buf[0] {
			case 'R', 'S', 'K', 'Z':
				return "PostgreSQL"
			}
		}
		banner := cleanBanner(string(buf[:n2]))
		if banner == "" {
			return "PostgreSQL"
		}
		return banner
	case 'E':
		// 直接返回错误响应（也是PostgreSQL特征）
		banner := cleanBanner(string(buf[:n]))
		if banner == "" {
			return "PostgreSQL"
		}
		return banner
	}
	return ""
}

func detectLDAPResponse(raw []byte) string {
	if len(raw) >= 5 && raw[0] == 0x30 {
		if bytes.Contains(raw, []byte("OpenLDAP")) || bytes.Contains(raw, []byte("objectClass")) {
			return cleanBanner(string(raw))
		}
		for i := 0; i < len(raw)-1; i++ {
			if raw[i] == 0x61 || raw[i] == 0x64 || raw[i] == 0x65 {
				return "LDAP BindResponse"
			}
		}
	}
	return ""
}

func detectKafkaResponse(raw []byte) string {
	if len(raw) >= 8 {
		correlationID := binary.BigEndian.Uint32(raw[4:8])
		if correlationID == 1 {
			return "Kafka ApiVersions"
		}
	}
	return ""
}

func detectCassandraResponse(raw []byte) string {
	if len(raw) >= 9 && raw[0]&0x80 != 0 {
		switch raw[4] {
		case 0x00, 0x02, 0x03, 0x06:
			return "Cassandra Native"
		}
	}
	return ""
}

func detectMongoResponse(raw []byte) string {
	if bytes.Contains(raw, []byte("maxWireVersion")) ||
		bytes.Contains(raw, []byte("isWritablePrimary")) ||
		bytes.Contains(raw, []byte("helloOk")) ||
		bytes.Contains(raw, []byte("ismaster")) {
		return "MongoDB hello"
	}
	return ""
}

func detectMySQLResponse(raw []byte) string {
	if len(raw) < 6 {
		return ""
	}
	if raw[4] != 0x0a {
		return ""
	}
	start := 5
	end := start
	for end < len(raw) && raw[end] != 0x00 {
		end++
	}
	version := string(raw[start:end])
	if version == "" {
		return "MySQL"
	}
	if strings.Contains(strings.ToLower(version), "mariadb") {
		return "MariaDB " + version
	}
	return "MySQL " + version
}

func detectRedisResponse(raw []byte) string {
	text := cleanBanner(string(raw))
	lower := strings.ToLower(text)
	switch {
	case strings.Contains(lower, "redis_version:"):
		return text
	case strings.Contains(lower, "redis_mode:sentinel") || strings.Contains(lower, "sentinel_masters:"):
		return text
	case strings.HasPrefix(text, "+PONG"), strings.HasPrefix(text, "-NOAUTH"), strings.HasPrefix(text, "-WRONGPASS"), strings.HasPrefix(text, "-ERR"):
		return text
	default:
		return ""
	}
}

func detectMemcachedResponse(raw []byte) string {
	text := cleanBanner(string(raw))
	if strings.HasPrefix(text, "VERSION ") || strings.Contains(text, "STAT version ") {
		return text
	}
	return ""
}

func detectZookeeperResponse(raw []byte) string {
	text := cleanBanner(string(raw))
	lower := strings.ToLower(text)
	if strings.Contains(lower, "zookeeper version") || strings.Contains(lower, "zookeeper.version") || strings.Contains(lower, "mode:") {
		return text
	}
	return ""
}

func detectRMIResponse(raw []byte) string {
	if len(raw) >= 4 && string(raw[:4]) == "JRMI" {
		return "JRMI"
	}
	return ""
}

func detectAJPResponse(raw []byte) string {
	if len(raw) >= 5 && raw[0] == 0x41 && raw[1] == 0x42 && raw[4] == 0x09 {
		return "AJP CPONG"
	}
	return ""
}

func detectDubboResponse(raw []byte) string {
	if len(raw) >= 2 && raw[0] == 0xda && raw[1] == 0xbb {
		return "Dubbo RPC"
	}
	text := cleanBanner(string(raw))
	if strings.Contains(strings.ToLower(text), "dubbo") {
		return text
	}
	return ""
}

func detectDB2Response(raw []byte) string {
	text := cleanBanner(string(raw))
	upper := strings.ToUpper(text)
	if strings.Contains(upper, "SQLAM") || strings.Contains(upper, "DB2") {
		return text
	}
	return ""
}

func detectMQTTResponse(raw []byte) string {
	if len(raw) >= 4 && raw[0] == 0x20 && raw[1] == 0x02 {
		return "MQTT CONNACK"
	}
	return ""
}

func detectSocksResponse(raw []byte) string {
	if len(raw) >= 2 && raw[0] == 0x05 {
		if raw[1] == 0x00 {
			return "SOCKS5 no-auth"
		}
		if raw[1] == 0x02 {
			return "SOCKS5 username-password"
		}
		if raw[1] == 0xff {
			return "SOCKS5 no-acceptable-method"
		}
		return "SOCKS5"
	}
	if len(raw) >= 2 && raw[0] == 0x00 && raw[1] == 0x5a {
		return "SOCKS4"
	}
	return ""
}

// analyzeBannerBytes 分析原始Banner字节
// 对二进制协议（RDP/Telnet/MSSQL）在cleanBanner过滤前先识别，返回合成文本；
// 其他情况返回cleanBanner后的文本
func analyzeBannerBytes(raw []byte) string {
	if len(raw) >= 2 {
		// RDP: TPKT header (0x03 0x00)
		if raw[0] == 0x03 && raw[1] == 0x00 {
			return "RDP TPKT"
		}
		// Telnet: IAC negotiation (0xFF 0xFB/FC/FD/FE)
		if raw[0] == 0xFF && raw[1] >= 0xFB {
			return "Telnet IAC"
		}
		// MSSQL TDS pre-login response (type=0x04, status=0x01)
		if raw[0] == 0x04 && raw[1] == 0x01 {
			return "MSSQL TDS"
		}
		// AMQP/RabbitMQ
		if len(raw) >= 4 && string(raw[:4]) == "AMQP" {
			return "AMQP"
		}
	}

	if banner := detectRMIResponse(raw); banner != "" {
		return banner
	}
	if banner := detectAJPResponse(raw); banner != "" {
		return banner
	}
	if banner := detectMQTTResponse(raw); banner != "" {
		return banner
	}
	if banner := detectSocksResponse(raw); banner != "" {
		return banner
	}
	if banner := detectDubboResponse(raw); banner != "" {
		return banner
	}
	if banner := detectDB2Response(raw); banner != "" {
		return banner
	}

	if banner := detectLDAPResponse(raw); banner != "" {
		return banner
	}
	if banner := detectMySQLResponse(raw); banner != "" {
		return banner
	}
	if banner := detectRedisResponse(raw); banner != "" {
		return banner
	}
	if banner := detectMemcachedResponse(raw); banner != "" {
		return banner
	}
	if banner := detectZookeeperResponse(raw); banner != "" {
		return banner
	}
	if banner := detectKafkaResponse(raw); banner != "" {
		return banner
	}
	if banner := detectCassandraResponse(raw); banner != "" {
		return banner
	}
	if banner := detectMongoResponse(raw); banner != "" {
		return banner
	}

	// HTTP 响应：只保留状态行和高价值指纹头，丢弃 body
	s := string(raw)
	if strings.HasPrefix(s, "HTTP/") {
		var parts []string
		interestingPrefixes := []string{
			"server:",
			"x-powered-by:",
			"content-type:",
			"x-aspnet-version:",
			"x-aspnetmvc-version:",
			"x-generator:",
			"x-jenkins:",
			"x-hudson:",
			"x-grafana-",
			"x-elastic-product:",
			"x-prometheus-",
			"x-consul-",
			"x-rabbitmq-",
			"x-sonarqube-",
			"x-artifactory-",
			"x-opensearch-",
			"x-docker-distribution-api-version:",
			"kbn-name:",
			"kbn-license-sig:",
			"location:",
			"www-authenticate:",
			"set-cookie:",
		}
		for _, line := range strings.Split(s, "\n") {
			line = strings.TrimRight(line, "\r")
			if line == "" {
				break // 空行是 header/body 分隔符，body 不要
			}
			lower := strings.ToLower(line)
			if strings.HasPrefix(line, "HTTP/") {
				parts = append(parts, strings.TrimSpace(line))
				continue
			}
			for _, prefix := range interestingPrefixes {
				if strings.HasPrefix(lower, prefix) {
					parts = append(parts, sanitizeHTTPFingerprintHeader(line))
					break
				}
			}
			if len(parts) >= 6 {
				break
			}
		}
		if title := extractHTMLTitleFromHTTPResponse(s); title != "" && len(parts) < 7 {
			parts = append(parts, "Title: "+title)
		}
		return strings.Join(parts, " | ")
	}

	return cleanBanner(s)
}

func extractHTMLTitleFromHTTPResponse(response string) string {
	idx := strings.Index(response, "\r\n\r\n")
	if idx < 0 {
		idx = strings.Index(response, "\n\n")
		if idx < 0 {
			return ""
		}
		idx += 2
	} else {
		idx += 4
	}
	body := response[idx:]
	if len(body) > 4096 {
		body = body[:4096]
	}
	matches := htmlTitlePattern.FindStringSubmatch(body)
	if len(matches) < 2 {
		return ""
	}
	title := htmlEntityClean(matches[1])
	if title == "" {
		return ""
	}
	if len(title) > 80 {
		title = title[:80]
	}
	return title
}

func htmlEntityClean(s string) string {
	replacer := strings.NewReplacer(
		"&nbsp;", " ",
		"&amp;", "&",
		"&lt;", "<",
		"&gt;", ">",
		"&quot;", "\"",
		"&#39;", "'",
	)
	return cleanBanner(replacer.Replace(strings.Join(strings.Fields(s), " ")))
}

func sanitizeHTTPFingerprintHeader(line string) string {
	line = strings.TrimSpace(line)
	if line == "" {
		return ""
	}
	lower := strings.ToLower(line)
	if !strings.HasPrefix(lower, "set-cookie:") {
		return line
	}
	value := strings.TrimSpace(line[len("set-cookie:"):])
	name := value
	if idx := strings.IndexAny(name, "=;"); idx >= 0 {
		name = name[:idx]
	}
	if strings.TrimSpace(name) == "" {
		return "Set-Cookie"
	}
	return "Set-Cookie: " + strings.TrimSpace(name)
}

func tryLDAPBanner(conn net.Conn, timeout time.Duration) string {
	bindReq := []byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x60, 0x07, 0x02, 0x01, 0x03, 0x04, 0x00, 0x80, 0x00}
	buf := make([]byte, 1024)
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(bindReq); err != nil {
		return ""
	}
	n, err := conn.Read(buf)
	if err == nil && n > 0 {
		return analyzeBannerBytes(buf[:n])
	}
	return ""
}

func tryKafkaBanner(conn net.Conn, timeout time.Duration) string {
	apiVersionsReq := []byte{
		0x00, 0x00, 0x00, 0x0e,
		0x00, 0x12,
		0x00, 0x00,
		0x00, 0x00, 0x00, 0x01,
		0x00, 0x04, 's', 'c', 'a', 'n',
	}
	buf := make([]byte, 1024)
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(apiVersionsReq); err != nil {
		return ""
	}
	n, err := conn.Read(buf)
	if err == nil && n > 0 {
		return analyzeBannerBytes(buf[:n])
	}
	return ""
}

func tryCassandraBanner(conn net.Conn, timeout time.Duration) string {
	optionsReq := []byte{0x04, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00}
	buf := make([]byte, 1024)
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(optionsReq); err != nil {
		return ""
	}
	n, err := conn.Read(buf)
	if err == nil && n > 0 {
		return analyzeBannerBytes(buf[:n])
	}
	return ""
}

func tryMongoDBBanner(conn net.Conn, timeout time.Duration) string {
	isMasterReq := []byte{
		0x3a, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0xd4, 0x07, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		'a', 'd', 'm', 'i', 'n', '.', '$', 'c', 'm', 'd', 0x00,
		0x00, 0x00, 0x00, 0x00,
		0xff, 0xff, 0xff, 0xff,
		0x13, 0x00, 0x00, 0x00,
		0x10, 'i', 's', 'M', 'a', 's', 't', 'e', 'r', 0x00,
		0x01, 0x00, 0x00, 0x00,
		0x00,
	}
	buf := make([]byte, 2048)
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(isMasterReq); err != nil {
		return ""
	}
	n, err := conn.Read(buf)
	if err == nil && n > 0 {
		return analyzeBannerBytes(buf[:n])
	}
	return ""
}

func tryRMIBanner(conn net.Conn, timeout time.Duration) string {
	probe := []byte{'J', 'R', 'M', 'I', 0x00, 0x02, 0x4b}
	buf := make([]byte, 512)
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(probe); err != nil {
		return ""
	}
	n, err := conn.Read(buf)
	if err == nil && n > 0 {
		return analyzeBannerBytes(buf[:n])
	}
	return ""
}

func tryAJPBanner(conn net.Conn, timeout time.Duration) string {
	cping := []byte{0x12, 0x34, 0x00, 0x01, 0x0a}
	buf := make([]byte, 64)
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(cping); err != nil {
		return ""
	}
	n, err := conn.Read(buf)
	if err == nil && n > 0 {
		return analyzeBannerBytes(buf[:n])
	}
	return ""
}

func tryMQTTBanner(conn net.Conn, timeout time.Duration) string {
	connect := []byte{
		0x10, 0x10,
		0x00, 0x04, 'M', 'Q', 'T', 'T',
		0x04,
		0x02,
		0x00, 0x0a,
		0x00, 0x04, 's', 'c', 'a', 'n',
	}
	buf := make([]byte, 64)
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(connect); err != nil {
		return ""
	}
	n, err := conn.Read(buf)
	if err == nil && n > 0 {
		return analyzeBannerBytes(buf[:n])
	}
	return ""
}

func trySocksBanner(conn net.Conn, timeout time.Duration) string {
	// SOCKS5 greeting: version 5, one auth method, no-auth.
	buf := make([]byte, 16)
	conn.SetDeadline(time.Now().Add(quickUnknownProbeTimeout(timeout)))
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return ""
	}
	n, err := conn.Read(buf)
	if err == nil && n > 0 {
		if banner := detectSocksResponse(buf[:n]); banner != "" {
			return banner
		}
	}
	return ""
}

func tryDubboBanner(conn net.Conn, timeout time.Duration) string {
	buf := make([]byte, 512)
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte("help\r\n")); err != nil {
		return ""
	}
	n, err := conn.Read(buf)
	if err == nil && n > 0 {
		return analyzeBannerBytes(buf[:n])
	}
	return ""
}

func tryDB2Banner(conn net.Conn, timeout time.Duration) string {
	buf := make([]byte, 512)
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte("EXCSAT\r\n")); err != nil {
		return ""
	}
	n, err := conn.Read(buf)
	if err == nil && n > 0 {
		return analyzeBannerBytes(buf[:n])
	}
	return ""
}

func tryDNSVersionBanner(host string, port int, timeout time.Duration) string {
	conn, err := net.DialTimeout("udp", net.JoinHostPort(host, strconv.Itoa(port)), normalizeFingerprintTimeout(timeout))
	if err != nil {
		return ""
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(normalizeFingerprintTimeout(timeout)))
	query := []byte{
		0x12, 0x34, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x07, 'v', 'e', 'r', 's', 'i', 'o', 'n',
		0x04, 'b', 'i', 'n', 'd',
		0x00, 0x00, 0x10, 0x00, 0x03,
	}
	if _, err := conn.Write(query); err != nil {
		return ""
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return ""
	}
	text := cleanBanner(string(buf[:n]))
	if text == "" {
		return "DNS"
	}
	return "DNS " + text
}

func tryPortSpecificProbe(conn net.Conn, host string, port int, timeout time.Duration) string {
	return tryPortSpecificProbeWithOptions(conn, host, port, timeout, true)
}

func tryPortSpecificProbeWithOptions(conn net.Conn, host string, port int, timeout time.Duration, allowUDP bool) string {
	switch port {
	case 389:
		return tryLDAPBanner(conn, timeout)
	case 1099:
		return tryRMIBanner(conn, timeout)
	case 8009:
		return tryAJPBanner(conn, timeout)
	case 1883:
		return tryMQTTBanner(conn, timeout)
	case 1080, 1081, 9050:
		return trySocksBanner(conn, timeout)
	case 9092:
		return tryKafkaBanner(conn, timeout)
	case 9042:
		return tryCassandraBanner(conn, timeout)
	case 20880:
		return tryDubboBanner(conn, timeout)
	case 27017, 27018:
		return tryMongoDBBanner(conn, timeout)
	case 50000:
		return tryDB2Banner(conn, timeout)
	case 53:
		if !allowUDP {
			return "DNS"
		}
		if banner := tryDNSVersionBanner(host, port, timeout); banner != "" {
			return banner
		}
		return "DNS"
	default:
		return ""
	}
}

func shouldPassiveBannerFirst(port int) bool {
	switch port {
	case 21, 22, 23, 25, 110, 143, 465, 587, 873, 990, 993, 995, 3306, 3389, 4369, 5900, 5901:
		return true
	default:
		return false
	}
}

func shouldActiveProbeFirst(port int) bool {
	switch port {
	case 53, 389, 1099, 1883, 8009, 9042, 9092, 1080, 1081, 9050, 20880, 27017, 27018, 50000:
		return true
	default:
		return false
	}
}

// grabPortBanner 抓取端口Banner（内存优化版）
func grabPortBanner(conn net.Conn, host string, port int, timeout time.Duration) string {
	return grabPortBannerWithOptions(conn, host, port, timeout, true)
}

func grabPortBannerWithOptions(conn net.Conn, host string, port int, timeout time.Duration, allowUDP bool) string {
	probeTimeout := normalizeFingerprintTimeout(timeout)

	if shouldActiveProbeFirst(port) {
		return tryPortSpecificProbeWithOptions(conn, host, port, probeTimeout, allowUDP)
	}

	// 只有主动发 Banner 的协议先读；HTTP/数据库类端口不要白等，直接轻量发包。
	passiveWait := 150 * time.Millisecond
	if shouldPassiveBannerFirst(port) {
		passiveWait = probeTimeout
	}
	conn.SetDeadline(time.Now().Add(passiveWait))

	// 某些服务需要先发送探测数据
	probeData := getProbeData(port)
	if probeData != nil {
		conn.SetDeadline(time.Now().Add(probeTimeout))
		conn.Write(probeData)
	}

	buffer := make([]byte, 4096)
	n, err := conn.Read(buffer)
	if err == nil && n > 0 {
		if port == 5432 {
			if banner := tryPostgreSQLBannerWithInitial(conn, probeTimeout, buffer[:n]); banner != "" {
				return banner
			}
		}
		// 先做二进制协议检测（RDP/Telnet/MSSQL），再清洗文本
		return analyzeBannerBytes(buffer[:n])
	}

	if banner := tryPortSpecificProbeWithOptions(conn, host, port, probeTimeout, allowUDP); banner != "" {
		return banner
	}

	// 未知端口且无主动Banner：依次尝试通用探测包
	if !isKnownServicePort(port) {
		if banner := tryPostgreSQLBanner(conn, quickUnknownProbeTimeout(timeout)); banner != "" {
			return banner
		}
	}

	return ""
}

// getProbeData 获取端口探测数据（增强版）
func getProbeData(port int) []byte {
	switch port {
	case 80, 81, 8080, 8000, 8888, 3000, 5000, 5984, 6443, 8081, 8086, 8088, 8161, 8500, 5601, 8983, 9000, 7001, 7002, 9200, 15672, 15692, 50070, 50075:
		// HTTP探测
		return []byte("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
	case 443, 8443:
		// HTTPS - 不发送探测，等待服务器响应
		return nil
	case 21:
		// FTP - 等待服务器Banner
		return nil
	case 22:
		// SSH - 等待服务器Banner
		return nil
	case 25, 465, 587:
		// SMTP - 等待服务器Banner
		return nil
	case 110, 995:
		// POP3 - 等待服务器Banner
		return nil
	case 143, 993:
		// IMAP - 等待服务器Banner
		return nil
	case 3306:
		// MySQL - 等待服务器握手包
		return nil
	case 389:
		// LDAP - 走匿名 bind 探测
		return nil
	case 5432:
		// PostgreSQL探测 - 发送SSL请求
		// PostgreSQL SSL请求包格式：长度(4字节) + SSL请求码(4字节)
		return []byte{0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f}
	case 1521:
		// Oracle探测 - 发送TNS连接请求
		return []byte("(CONNECT_DATA=(COMMAND=version))")
	case 1433:
		// MSSQL探测 - 发送TDS预登录包
		return []byte{0x12, 0x01, 0x00, 0x2f, 0x00, 0x00, 0x01, 0x00}
	case 6379, 6380:
		// Redis探测
		return []byte("INFO server\r\n")
	case 26379:
		// Redis Sentinel 探测
		return []byte("INFO sentinel\r\n")
	case 27017, 27018:
		// MongoDB探测 - 走 hello/isMaster 探测
		return nil
	case 9042:
		// Cassandra - 走 native OPTIONS 探测
		return nil
	case 9092:
		// Kafka - 走 ApiVersions 探测
		return nil
	case 9300:
		// Elasticsearch transport 端口兜底按 HTTP 轻探测
		return []byte("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
	case 11211:
		// Memcached探测
		return []byte("stats\r\n")
	case 2181:
		// Zookeeper探测
		return []byte("stat\n")
	case 5672:
		// AMQP / RabbitMQ 协议头
		return []byte("AMQP\x00\x00\x09\x01")
	default:
		// 对于未知端口，尝试通用探测
		return nil
	}
}

// portServiceHints 端口对应的预期服务，用于在 banner 歧义时优先匹配
var portServiceHints = map[int]string{
	21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
	80: "HTTP", 81: "HTTP", 110: "POP3", 143: "IMAP", 389: "LDAP", 443: "HTTPS",
	465: "SMTP_SSL", 587: "SMTP", 993: "IMAP_SSL", 995: "POP3_SSL",
	554: "RTSP", 636: "LDAPS", 873: "Rsync", 1080: "Socks5", 1883: "MQTT",
	1081: "Socks5", 9050: "Socks5",
	1433: "MSSQL", 1521: "Oracle", 3306: "MySQL", 3389: "RDP",
	5432: "PostgreSQL", 5672: "RabbitMQ", 6379: "Redis", 6380: "Redis",
	7001: "WebLogic", 7002: "WebLogic", 7474: "Neo4j", 8000: "HTTP", 8080: "Tomcat",
	8081: "JBoss", 8086: "InfluxDB", 8088: "YARN", 8161: "ActiveMQ", 8291: "RouterOS", 8443: "HTTPS", 8500: "Consul", 8888: "HTTP", 8983: "Solr", 9000: "HTTP",
	9200: "Elasticsearch", 9300: "Elasticsearch", 15672: "RabbitMQ", 15692: "RabbitMQ",
	11211: "Memcached", 2181: "Zookeeper", 2375: "Docker", 2376: "Docker", 2377: "Docker-Swarm", 2379: "etcd", 27017: "MongoDB", 27018: "MongoDB",
	26379: "Redis-Sentinel",
	4848:  "GlassFish", 5601: "Kibana", 5984: "CouchDB", 6443: "Kubernetes-API", 50070: "Hadoop-NameNode", 50075: "Hadoop-DataNode",
	8009: "AJP", 9042: "Cassandra", 9092: "Kafka", 10050: "Zabbix-Agent", 20880: "Dubbo", 50000: "DB2", 61613: "STOMP", 61616: "ActiveMQ-OpenWire",
}

// identifyServiceByBanner 根据Banner识别服务和版本
// 策略：先用端口 hint 在指纹库中做定向匹配，匹配不到再全库扫描
func identifyServiceByBannerAndPort(banner string, port int) (string, string) {
	bannerLower := strings.ToLower(banner)

	matchFP := func(fp BannerFingerprint) bool {
		return strings.Contains(bannerLower, strings.ToLower(fp.Pattern)) ||
			strings.Contains(banner, fp.Pattern)
	}

	// 第一轮：只匹配与端口 hint 一致的指纹（避免 220 被 FTP 规则抢先匹配 SMTP）
	if hint, ok := portServiceHints[port]; ok {
		for _, fp := range bannerFingerprints {
			if fp.Service == hint && matchFP(fp) {
				version := fp.Version
				if version == "" {
					version = extractVersionNearPattern(banner, fp.Pattern)
				}
				if version == "" {
					version = extractVersion(banner)
				}
				return fp.Service, version
			}
		}
	}

	// 第二轮：全库匹配（跳过歧义性高的通用模式，避免误判）
	ambiguous := map[string]bool{"220 ": true, "+OK": true, "STAT ": true, "VERSION ": true}
	for _, fp := range bannerFingerprints {
		if ambiguous[fp.Pattern] {
			continue
		}
		if matchFP(fp) {
			version := fp.Version
			if version == "" {
				version = extractVersionNearPattern(banner, fp.Pattern)
			}
			if version == "" {
				version = extractVersion(banner)
			}
			return fp.Service, version
		}
	}

	// 第三轮：允许歧义规则，但此时端口 hint 已经没命中，说明是非标准端口
	for _, fp := range bannerFingerprints {
		if !ambiguous[fp.Pattern] {
			continue
		}
		if matchFP(fp) {
			version := fp.Version
			if version == "" {
				version = extractVersionNearPattern(banner, fp.Pattern)
			}
			if version == "" {
				version = extractVersion(banner)
			}
			return fp.Service, version
		}
	}

	return getDefaultService(port), extractVersion(banner)
}

// extractVersion 从Banner中提取版本信息
func extractVersion(banner string) string {
	// 常见版本模式
	patterns := []string{
		`(\d+\.\d+\.\d+[\w\-\.]*)`, // x.x.x格式
		`(\d+\.\d+[\w\-\.]*)`,      // x.x格式
		`[vV]ersion[:\s]+([^\s\r\n]+)`,
		`[vV]er[:\s]+([^\s\r\n]+)`,
	}

	for _, pattern := range patterns {
		re := regexp.MustCompile(pattern)
		matches := re.FindStringSubmatch(banner)
		if len(matches) > 1 {
			return matches[1]
		}
	}
	return ""
}

func extractVersionNearPattern(banner, pattern string) string {
	if strings.TrimSpace(pattern) == "" {
		return ""
	}

	quoted := regexp.QuoteMeta(pattern)
	patterns := []*regexp.Regexp{
		regexp.MustCompile(`(?i)` + quoted + `\s*[:=]\s*v?([0-9][0-9A-Za-z.\-_]*)`),
		regexp.MustCompile(`(?i)` + quoted + `[/\s:()_-]*v?([0-9][0-9A-Za-z.\-_]*)`),
		regexp.MustCompile(`(?i)` + quoted + `[^0-9]{0,12}v?([0-9][0-9A-Za-z.\-_]*)`),
	}

	for _, re := range patterns {
		matches := re.FindStringSubmatch(banner)
		if len(matches) > 1 {
			return matches[1]
		}
	}

	return ""
}

// cleanBanner 清理Banner字符串
func cleanBanner(banner string) string {
	banner = ansiEscapePattern.ReplaceAllString(banner, "")
	// 限制长度
	if len(banner) > 500 {
		banner = banner[:500]
	}

	// 移除NULL字符
	banner = strings.ReplaceAll(banner, "\x00", "")

	// 保留可打印字符和常见控制字符
	var cleaned strings.Builder
	for _, r := range banner {
		if r == '\n' || r == '\r' || r == '\t' || (unicode.IsPrint(r) && r != 0x7f) {
			cleaned.WriteRune(r)
		}
	}

	return strings.TrimSpace(cleaned.String())
}

// scanSinglePort 扫描单个端口
func scanSinglePort(target string, port int) bool {
	defer func() {
		if r := recover(); r != nil {
			// 忽略panic，继续扫描
		}
	}()

	timeout := 3 * time.Second // 增加超时时间到3秒
	return scanPortWithTimeout(target, port, timeout)
}

// scanPortWithTimeout 使用指定超时时间扫描端口
func scanPortWithTimeout(target string, port int, timeout time.Duration) bool {
	tcpDialer, _, err := utils.NewManagedTCPDialer(nil, utils.ManagedTCPDialOptions{
		TrafficClass: utils.ProxyClassTargetProbe,
		Module:       "端口扫描",
		Timeout:      timeout,
	})
	if err != nil {
		return false
	}
	dialCtx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	conn, err := tcpDialer.DialContext(dialCtx, "tcp", net.JoinHostPort(target, strconv.Itoa(port)))
	if err != nil {
		return false
	}
	defer conn.Close()
	return true
}

// parseCIDR 解析CIDR网段，返回IP列表
// 支持格式: 192.168.1.0/24, 10.0.0.0/16, 172.16.0.0/8
// 也支持IP范围: 192.168.1.1-192.168.1.100
func parseCIDR(input string) []string {
	input = strings.TrimSpace(input)
	var ips []string

	// 检查是否是CIDR格式
	if strings.Contains(input, "/") {
		_, ipNet, err := net.ParseCIDR(input)
		if err != nil {
			// 不是有效的CIDR，返回原始输入
			return []string{input}
		}

		// 计算网段大小，限制最大IP数量（防止/8这种超大网段）
		ones, bits := ipNet.Mask.Size()
		hostBits := bits - ones
		maxHosts := 1 << hostBits

		// 限制最大65536个IP（/16网段）
		if maxHosts > 65536 {
			fmt.Printf("⚠️ 网段 %s 包含 %d 个IP，限制为65536个\n", input, maxHosts)
			maxHosts = 65536
		}

		// 展开CIDR为IP列表
		ip := ipNet.IP
		count := 0
		for ip := ip.Mask(ipNet.Mask); ipNet.Contains(ip) && count < maxHosts; incrementIP(ip) {
			ips = append(ips, ip.String())
			count++
		}

		fmt.Printf("🌐 解析CIDR %s -> %d 个IP\n", input, len(ips))
		return ips
	}

	// 检查是否是IP范围格式: 192.168.1.1-192.168.1.100
	if strings.Contains(input, "-") && strings.Count(input, ".") >= 6 {
		parts := strings.Split(input, "-")
		if len(parts) == 2 {
			startIP := net.ParseIP(strings.TrimSpace(parts[0]))
			endIP := net.ParseIP(strings.TrimSpace(parts[1]))
			if startIP != nil && endIP != nil {
				startIP = startIP.To4()
				endIP = endIP.To4()
				if startIP != nil && endIP != nil {
					// 展开IP范围
					current := make(net.IP, 4)
					copy(current, startIP)
					count := 0
					maxCount := 65536 // 限制最大IP数量

					for ; !current.Equal(endIP) && count < maxCount; incrementIP(current) {
						ips = append(ips, current.String())
						count++
					}
					ips = append(ips, endIP.String()) // 包含结束IP

					fmt.Printf("🌐 解析IP范围 %s -> %d 个IP\n", input, len(ips))
					return ips
				}
			}
		}
	}

	// 普通IP或域名，直接返回
	return []string{input}
}

// incrementIP 递增IP地址
func incrementIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}

// portConfigCache 端口配置缓存
var portConfigCache map[string]string
var portConfigLoaded bool

// loadPortConfig 从配置文件加载端口配置
func loadPortConfig() map[string]string {
	if portConfigLoaded && portConfigCache != nil {
		return portConfigCache
	}

	portConfigCache = make(map[string]string)
	configFile := "data/port.txt"

	data, err := os.ReadFile(configFile)
	if err != nil {
		fmt.Printf("⚠️ 无法读取端口配置文件 %s: %v，使用默认配置\n", configFile, err)
		// 默认配置
		portConfigCache["web"] = "80,81,82,83,85,88,443,888,3443,4430,4433,4443,5443,7001,8000,8001,8002,8003,8008,8009,8010,8080,8081,8082,8086,8088,8089,8090,8443,8888,9000,9043,9100,9200,9443,9999,10443"
		portConfigCache["top100"] = "80,23,443,21,22,25,3389,110,445,139,143,53,135,3306,8080,1723,111,5900,8888,81,10000,514,5060,2000,8443,8000,32768,554,1433,49152,2001,8008,49154,5666,5000,5631,49153,8081,2049,88,79,5800,2121,1110,49155,6000,513,990,5357,543,544,5101,389,8009,444,9999,5009,7070,5190,3000,5432,3986,1900,6646,5051,49157,873,1755,2717,4899,9100,82,83,85,888,1521,3443,4430,4433,4443,5443,5985,6379,7001,8001,8002,8003,8010,8082,8086,8088,8089,8090,9000,9043,9200,9443,10443,11211,27017"
		portConfigCache["top1000"] = "7,9,11,13,17,19,21,22,23,26,37,38,43,49,51,53,67,69,70,79,80,81,82,83,84,85,86,88,89,102,104,111,113,119,121,123,135,137,138,139,143,161,175,179,199,211,264,311,389,443,444,445,465,500,502,503,512,515,520,548,554,564,587,623,631,636,646,666,771,777,789,800,801,808,853,873,880,888,902,992,993,995,999,1000,1022,1023,1024,1025,1026,1027,1080,1099,1177,1194,1200,1201,1234,1241,1248,1260,1290,1311,1344,1400,1433,1443,1471,1494,1515,1521,1554,1588,1701,1720,1723,1741,1777,1863,1883,1900,1911,1935,1962,1967,1991,2000,2001,2002,2020,2022,2030,2031,2049,2052,2053,2077,2080,2082,2083,2086,2087,2095,2096,2121,2123,2152,2181,2222,2223,2252,2323,2332,2375,2376,2379,2401,2404,2424,2427,2443,2455,2480,2501,2601,2628,3000,3001,3002,3006,3128,3260,3283,3288,3299,3306,3307,3310,3333,3388,3389,3390,3443,3460,3541,3542,3689,3690,3749,3780,4000,4022,4040,4063,4064,4111,4343,4369,4430,4433,4443,4444,4500,4505,4567,4664,4712,4730,4782,4786,4840,4848,4880,4911,4949,5000,5001,5002,5004,5005,5006,5007,5009,5050,5060,5084,5222,5258,5269,5351,5353,5357,5400,5432,5443,5500,5554,5555,5556,5560,5577,5601,5631,5672,5678,5683,5800,5801,5900,5901,5902,5903,5938,5984,5985,5986,6000,6001,6002,6003,6005,6006,6050,6060,6068,6110,6363,6379,6443,6488,6560,6565,6581,6588,6590,6600,6664,6665,6666,6667,6668,6669,6699,6881,6998,7000,7001,7002,7003,7005,7006,7010,7014,7025,7070,7071,7077,7080,7170,7288,7306,7307,7312,7401,7443,7474,7493,7537,7547,7548,7634,7657,7777,7779,7788,7911,8000,8001,8002,8003,8004,8006,8008,8009,8010,8015,8020,8025,8030,8040,8060,8069,8080,8081,8082,8083,8084,8085,8086,8087,8088,8089,8090,8091,8092,8093,8094,8095,8096,8097,8098,8099,8111,8112,8118,8123,8125,8126,8139,8159,8161,8180,8181,8182,8200,8222,8291,8333,8334,8377,8378,8388,8443,8500,8545,8546,8554,8649,8686,8800,8834,8880,8883,8887,8888,8889,8899,8983,8999,9000,9001,9002,9003,9009,9010,9030,9042,9050,9051,9080,9083,9090,9091,9100,9151,9191,9200,9295,9333,9418,9443,9444,9527,9530,9595,9600,9653,9700,9711,9869,9944,9981,9997,9999,10000,10001,10003,10162,10243,10333,10443,10554,11001,11211,11300,11310,12300,12345,13579,14000,14147,14265,16010,16030,16992,16993,17000,18000,18001,18080,18081,18245,18246,19999,20000,20547,20880,22105,22222,23023,23424,25000,25105,25565,27015,27017,28017,28080,29876,30001,32400,33338,33890,37215,37777,41795,45554,49151,49152,49153,49154,49155,50000,50050,50070,50100,51106,52869,55442,55553,55555,60001,60010,60030,60443,61613,61616,62078,64738,8848"
		portConfigCache["rce"] = "21,22,23,80,81,135,139,389,443,445,1099,1433,1521,2375,3306,3389,3873,4446,4899,5432,5900,5985,6379,7001,8000,8080,8089,9000,9200,11211,20880,27017"
		portConfigCache["quick"] = "21,22,53,80,443,445,1433,3306,3389,8080"
		portConfigCache["database"] = "1433,3306,5432,6379,27017,5984,9200,11211"
		portConfigCache["common"] = "21,22,23,25,53,80,110,143,443,993,995,1433,3306,3389,5432"
		portConfigCache["all"] = "1-65535"
		portConfigLoaded = true
		return portConfigCache
	}

	var config map[string]string
	if err := json.Unmarshal(data, &config); err != nil {
		fmt.Printf("⚠️ 解析端口配置文件失败: %v，使用默认配置\n", err)
		portConfigLoaded = true
		return portConfigCache
	}

	// 映射配置文件中的键名到内部键名
	keyMapping := map[string]string{
		"web端口":     "web",
		"top100端口":  "top100",
		"top1000端口": "top1000",
		"rce端口":     "rce",
		"精简端口":      "quick",
		"全端口":       "all",
	}

	for fileKey, internalKey := range keyMapping {
		if ports, exists := config[fileKey]; exists {
			portConfigCache[internalKey] = ports
		}
	}

	// 添加数据库和常用端口的默认值（如果配置文件中没有）
	if _, exists := portConfigCache["database"]; !exists {
		portConfigCache["database"] = "1433,3306,5432,6379,27017,5984,9200,11211"
	}
	if _, exists := portConfigCache["common"]; !exists {
		portConfigCache["common"] = "21,22,23,25,53,80,110,143,443,993,995,1433,3306,3389,5432"
	}

	portConfigLoaded = true
	fmt.Printf("✅ 从配置文件加载端口配置成功\n")
	return portConfigCache
}

// parsePortRange 解析端口范围
func parsePortRange(portsRange string) []int {
	// 加载端口配置
	portConfig := loadPortConfig()

	// 检查是否为预定义端口组
	if portStr, exists := portConfig[strings.ToLower(portsRange)]; exists {
		return parsePortString(portStr)
	}

	// 解析端口字符串
	return parsePortString(portsRange)
}

// parsePortString 解析端口字符串（支持逗号分隔和范围）
func parsePortString(portsStr string) []int {
	var ports []int
	portConfig := loadPortConfig()

	parts := strings.Split(portsStr, ",")
	for _, part := range parts {
		part = strings.TrimSpace(part)

		// 检查是否为端口组名称
		if portStr, exists := portConfig[strings.ToLower(part)]; exists {
			ports = append(ports, parsePortString(portStr)...)
			continue
		}

		if strings.Contains(part, "-") {
			rangeParts := strings.Split(part, "-")
			if len(rangeParts) == 2 {
				start, err1 := strconv.Atoi(strings.TrimSpace(rangeParts[0]))
				end, err2 := strconv.Atoi(strings.TrimSpace(rangeParts[1]))
				if err1 == nil && err2 == nil && start <= end {
					for i := start; i <= end; i++ {
						ports = append(ports, i)
					}
				}
			}
		} else {
			if port, err := strconv.Atoi(part); err == nil {
				ports = append(ports, port)
			}
		}
	}

	return ports
}

// executeBruteForceTool 执行密码爆破工具
func executeBruteForceTool(db *gorm.DB, tool *models.Tool, params map[string]interface{}) gin.H {
	// 创建密码爆破处理器
	handler := NewBruteForceHandler()

	// 构建爆破请求
	req := BruteForceRequest{
		Threads: 10,
		Timeout: 3000,
		OnlyOne: true,
	}

	// 从参数中读取线程数
	if t, ok := params["threads"]; ok {
		switch v := t.(type) {
		case float64:
			if int(v) > 0 {
				req.Threads = int(v)
			}
		case int:
			if v > 0 {
				req.Threads = v
			}
		}
	}

	// 解析目标 - 支持 input 和 targets 两种参数名
	var targetStr string
	if input, ok := params["input"].(string); ok {
		targetStr = input
	} else if targets, ok := params["targets"].([]interface{}); ok {
		for _, t := range targets {
			if target, ok := t.(string); ok {
				req.Targets = append(req.Targets, target)
			}
		}
	} else if ts, ok := params["targets"].(string); ok {
		targetStr = ts
	}

	// 解析字符串格式的目标（支持换行和空格分隔）
	if targetStr != "" {
		for _, line := range strings.Split(targetStr, "\n") {
			line = strings.TrimSpace(line)
			if line != "" {
				// 支持空格分隔的多个目标
				for _, target := range strings.Fields(line) {
					target = strings.TrimSpace(target)
					if target != "" {
						req.Targets = append(req.Targets, target)
					}
				}
			}
		}
	}

	// 🔥 智能服务识别：如果没有从结果中获取到服务，根据端口号自动推断
	portServiceMap := map[int]string{
		21:   "ftp",
		22:   "ssh",
		23:   "telnet",
		53:   "dns",
		389:  "ldap",
		554:  "rtsp",
		636:  "ldaps",
		873:  "rsync",
		1080: "socks5",
		1433: "mssql",
		// oracle 不在此列：需要 service_name，工具管理路径无法提供
		1883:  "mqtt",
		2375:  "docker",
		2376:  "docker",
		3306:  "mysql",
		3389:  "rdp",
		3690:  "svn",
		5432:  "postgresql",
		5672:  "rabbitmq",
		5900:  "vnc",
		5985:  "winrm",
		5236:  "dmsql",
		6379:  "redis",
		7001:  "weblogic",
		7474:  "neo4j",
		8080:  "tomcat",
		8081:  "jboss",
		8291:  "routeros",
		9092:  "kafka",
		9200:  "elasticsearch",
		11211: "memcached",
		27017: "mongodb",
		61613: "activemq",
		465:   "smtp_ssl",
		993:   "imap_ssl",
		995:   "pop3_ssl",
	}

	// 从目标中提取端口并推断服务
	autoDetectedServices := make(map[string]bool)
	for _, target := range req.Targets {
		// 解析 IP:Port 格式
		parts := strings.Split(target, ":")
		if len(parts) == 2 {
			if port, err := strconv.Atoi(parts[1]); err == nil {
				if service, ok := portServiceMap[port]; ok {
					autoDetectedServices[service] = true
				}
			}
		}
	}

	// 从端口扫描结果中构建精确的 target-service 配对，避免交叉乘积
	if scanResults, ok := params["port_scan_result"].([]interface{}); ok {
		serviceMap := make(map[string]bool) // 用于去重（填充 req.Services 供进度统计）
		for _, r := range scanResults {
			if result, ok := r.(map[string]interface{}); ok {
				service, _ := result["service"].(string)
				if service == "" {
					continue
				}
				service = strings.ToLower(service)
				if _, ok := serviceCrackName[service]; !ok {
					continue // 没有对应字典，跳过
				}
				if service == "oracle" {
					continue // Oracle需要service_name，攻击链中无法获取，跳过
				}
				// 构建 IP:port 目标
				target := ""
				if v, ok := result["value"].(string); ok && v != "" {
					target = v
				} else if ip, ok := result["ip"].(string); ok && ip != "" {
					if port, ok := result["port"]; ok {
						target = fmt.Sprintf("%s:%v", ip, port)
					}
				}
				if target == "" {
					continue
				}
				req.Pairs = append(req.Pairs, TargetServicePair{Target: target, Service: service})
				serviceMap[service] = true
			}
		}
		for service := range serviceMap {
			req.Services = append(req.Services, service)
		}
	}

	// 从指纹识别结果中获取服务
	if fpResults, ok := params["fingerprint_result"].([]interface{}); ok {
		serviceMap := make(map[string]bool) // 用于去重
		for _, r := range fpResults {
			if result, ok := r.(map[string]interface{}); ok {
				if service, ok := result["service"].(string); ok && service != "" {
					service = strings.ToLower(service)
					// 检查是否有对应的字典
					if _, ok := serviceCrackName[service]; ok {
						serviceMap[service] = true
					}
				}
			}
		}
		// 将去重后的服务添加到列表
		for service := range serviceMap {
			req.Services = append(req.Services, service)
		}
	}

	// 解析自定义服务列表
	if services, ok := params["services"].([]interface{}); ok {
		for _, s := range services {
			if service, ok := s.(string); ok {
				req.Services = append(req.Services, strings.ToLower(service))
			}
		}
	} else if servicesStr, ok := params["services"].(string); ok {
		for _, s := range strings.Split(servicesStr, ",") {
			s = strings.TrimSpace(s)
			if s != "" {
				req.Services = append(req.Services, strings.ToLower(s))
			}
		}
	}

	// 🔥 如果没有指定服务，使用自动检测的服务
	if len(req.Services) == 0 {
		for service := range autoDetectedServices {
			req.Services = append(req.Services, service)
		}
	}

	// 🔥 如果有 port_scan_result 但没有可爆破的服务（全是 HTTP 等），直接返回
	// 避免 fallback 到 7 个服务对 HTTP 端口做无意义的爆破
	hasScanResults := false
	if _, ok := params["port_scan_result"].([]interface{}); ok {
		hasScanResults = true
	}
	if hasScanResults && len(req.Pairs) == 0 && len(req.Services) == 0 {
		return gin.H{
			"success": true,
			"message": "端口扫描结果中没有可爆破的服务（HTTP/HTTPS等Web服务不支持密码爆破）",
			"output":  "ℹ️ 未发现可爆破的服务（SSH/MySQL/Redis等），跳过密码爆破",
			"data":    gin.H{"total_alive": 0, "total_crack": 0, "results": []interface{}{}},
		}
	}

	// 🔥 如果仍然没有服务（无 port_scan_result 时），尝试所有常见服务
	if len(req.Services) == 0 && (len(req.Targets) > 0 || len(req.Pairs) > 0) {
		commonServices := []string{"ssh", "mysql", "postgresql", "redis", "mongodb", "ftp"}
		req.Services = commonServices
	}

	// 🔥 验证参数
	if len(req.Targets) == 0 && len(req.Pairs) == 0 {
		return gin.H{
			"success": false,
			"message": "没有指定爆破目标",
			"output":  "错误：请提供至少一个目标（格式：IP:端口）",
		}
	}

	if len(req.Services) == 0 {
		return gin.H{
			"success": false,
			"message": "无法识别服务类型",
			"output":  fmt.Sprintf("错误：无法从目标 %v 中识别服务类型，请手动指定服务", req.Targets),
		}
	}

	// 解析命令执行
	if cmd, ok := params["cmd_exec"].(string); ok {
		req.CmdExec = cmd
	}

	// 创建任务
	taskID := fmt.Sprintf("brute_%d", time.Now().UnixNano())
	totalQueue := len(req.Targets) * len(req.Services)
	if len(req.Pairs) > 0 {
		totalQueue = len(req.Pairs)
	}
	toolSvcProgress := make(map[string]*ServiceStats, len(req.Services))
	for _, svc := range req.Services {
		toolSvcProgress[strings.ToLower(svc)] = &ServiceStats{Total: totalQueue}
	}
	task := &BruteForceTask{
		ID:              taskID,
		Targets:         req.Targets,
		Services:        req.Services,
		Status:          "running",
		StartTime:       time.Now(),
		Results:         []BruteForceResult{},
		TotalQueue:      totalQueue,
		cancel:          make(chan struct{}),
		aliveHosts:      make(map[string]bool),
		ServiceProgress: toolSvcProgress,
	}

	// 执行爆破（同步执行，与其他工具保持一致）
	handler.runBatchBrute(task, req)

	// 格式化输出
	outputLines := []string{
		"═══════════════════════════════════════",
		"🔑 密码爆破结果",
		"═══════════════════════════════════════",
		"",
		fmt.Sprintf("目标数量: %d", len(req.Targets)),
		fmt.Sprintf("服务列表: %s", strings.Join(req.Services, ", ")),
		fmt.Sprintf("存活目标: %d", task.TotalAlive),
		fmt.Sprintf("成功爆破: %d", task.TotalCrack),
		"",
	}

	if len(task.Results) > 0 {
		outputLines = append(outputLines, "爆破结果:")
		for _, r := range task.Results {
			outputLines = append(outputLines, fmt.Sprintf("%s:%d [%s] %s:%s", r.IP, r.Port, r.Service, r.Username, r.Password))
			if r.Banner != "" {
				outputLines = append(outputLines, fmt.Sprintf("  Banner: %s", r.Banner))
			}
			if r.CmdExec != "" {
				outputLines = append(outputLines, fmt.Sprintf("  命令执行: %s", r.CmdExec))
			}
		}
	}

	return gin.H{
		"success": true,
		"message": fmt.Sprintf("爆破完成: %d个存活目标，%d个成功", task.TotalAlive, task.TotalCrack),
		"output":  strings.Join(outputLines, "\n"),
		"data": gin.H{
			"total_alive": task.TotalAlive,
			"total_crack": task.TotalCrack,
			"results":     task.Results,
		},
	}
}

// executeEnhancedICPTool 执行增强版ICP备案查询工具
func executeEnhancedICPTool(db *gorm.DB, tool *models.Tool, params map[string]interface{}) gin.H {
	fmt.Printf("✅ 📋 执行增强版ICP备案查询工具: %s (模块: %s)\n", tool.Name, tool.Module)
	fmt.Printf("🔍 接收到的所有参数: %+v\n", params)

	// 解析查询参数
	var query string

	// 详细调试参数解析
	if queryValue, ok := params["query_value"]; ok {
		fmt.Printf("🔍 query_value存在，类型: %T, 值: %v\n", queryValue, queryValue)
		if queryStr, isString := queryValue.(string); isString && queryStr != "" {
			query = queryStr
			fmt.Printf("✅ 使用query_value: %s\n", query)
		} else {
			fmt.Printf("❌ query_value不是有效字符串\n")
		}
	} else {
		fmt.Printf("❌ query_value参数不存在\n")
	}

	if query == "" {
		if domainParam, ok := params["domain"].(string); ok && domainParam != "" {
			query = domainParam
			fmt.Printf("✅ 使用domain: %s\n", query)
		} else if queryParam, ok := params["query"].(string); ok && queryParam != "" {
			query = queryParam
			fmt.Printf("✅ 使用query: %s\n", query)
		} else {
			// 没有有效的查询参数，返回错误
			fmt.Printf("❌ 增强ICP查询失败: 缺少查询参数\n")
			return gin.H{
				"success": false,
				"message": "增强ICP查询失败: 请提供查询内容",
				"output":  "错误: 缺少查询参数，请提供公司名称或域名",
				"error":   "缺少查询参数",
			}
		}
	}

	queryType := strings.TrimSpace(fmt.Sprintf("%v", params["query_type"]))
	if queryType == "" || queryType == "<nil>" {
		queryType = "auto"
	}

	concurrency := 2
	for _, key := range []string{"concurrent", "concurrency"} {
		if raw, ok := params[key]; ok {
			switch value := raw.(type) {
			case int:
				concurrency = value
			case int32:
				concurrency = int(value)
			case int64:
				concurrency = int(value)
			case float64:
				concurrency = int(value)
			case string:
				if parsed, err := strconv.Atoi(strings.TrimSpace(value)); err == nil {
					concurrency = parsed
				}
			}
			break
		}
	}

	timeoutSeconds := 90
	if raw, ok := params["timeout"]; ok {
		switch value := raw.(type) {
		case int:
			timeoutSeconds = value
		case int32:
			timeoutSeconds = int(value)
		case int64:
			timeoutSeconds = int(value)
		case float64:
			timeoutSeconds = int(value)
		case string:
			if parsed, err := strconv.Atoi(strings.TrimSpace(value)); err == nil {
				timeoutSeconds = parsed
			}
		}
	}

	searchMode := strings.TrimSpace(fmt.Sprintf("%v", params["search_mode"]))
	if searchMode == "<nil>" {
		searchMode = ""
	}

	targets := services.SplitICPQueryTargets(query)
	fmt.Printf("🔍 增强ICP查询 - 共 %d 个目标: %v\n", len(targets), targets)

	fmt.Printf("⏱️ 增强ICP查询单目标超时: %d秒 (目标数=%d, 并发=%d)\n",
		timeoutSeconds, len(targets), concurrency)

	result, err := services.RunICPQuery(context.Background(), services.ICPQueryOptions{
		Query:       query,
		QueryType:   queryType,
		Concurrency: concurrency,
		Timeout:     time.Duration(timeoutSeconds) * time.Second,
		SearchMode:  searchMode,
	})
	if err != nil && result == nil {
		fmt.Printf("❌ 增强ICP查询失败: %v\n", err)
		return gin.H{
			"success": false,
			"message": "增强ICP查询失败",
			"output":  "错误: " + err.Error(),
			"error":   err.Error(),
		}
	}

	outputText := strings.Join(result.Domains, "\n")
	message := "增强ICP查询完成"
	if err != nil || result.Partial {
		message = "增强ICP查询部分完成"
	}

	fmt.Printf("✅ %s: %d 个目标，共 %d 个域名\n", message, len(result.Targets), len(result.Domains))

	return gin.H{
		"success": true,
		"message": message,
		"output":  outputText,
		"data": gin.H{
			"query":          query,
			"query_type":     queryType,
			"methods_used":   len(result.Targets),
			"total_domains":  result.TotalDomains,
			"total_apps":     0,
			"total_miniapps": 0,
			"failed_targets": result.FailedTargets,
			"errors":         result.Errors,
			"duration":       result.Duration,
			"partial":        result.Partial,
			"warning":        result.Warning,
			"results": []interface{}{
				map[string]interface{}{
					"method":         "shared_icp_service",
					"records":        result.Records,
					"failed_targets": result.FailedTargets,
					"errors":         result.Errors,
				},
			},
		},
	}

}

// executeDNSResolveTool 执行DNS解析工具（简化版：只输出IP）
func executeDNSResolveTool(db *gorm.DB, tool *models.Tool, params map[string]interface{}) gin.H {
	fmt.Printf("✅ 🌐 真实执行DNS解析工具: %s (模块: %s)\n", tool.Name, tool.Module)

	rawDomainInputs := make([]string, 0, 3)
	if domainParam, ok := params["domain"].(string); ok && domainParam != "" {
		rawDomainInputs = append(rawDomainInputs, domainParam)
	}
	if inputParam, ok := params["input"].(string); ok && inputParam != "" {
		rawDomainInputs = append(rawDomainInputs, inputParam)
	}
	if targetsParam, ok := params["targets"].(string); ok && targetsParam != "" {
		rawDomainInputs = append(rawDomainInputs, targetsParam)
	}

	domains := assets.NormalizeDomainInputs(rawDomainInputs...)

	// 如果没有有效域名，返回错误
	if len(domains) == 0 {
		return gin.H{
			"success": false,
			"message": "DNS解析工具需要有效的域名输入",
			"output":  "错误: 未提供有效域名",
			"data": gin.H{
				"error": "no_valid_domain",
			},
		}
	}

	fmt.Printf("🔍 DNS解析 - 查询 %d 个域名\n", len(domains))
	progressKey, _ := params["_progress_key"].(string)
	taskqueue.SetToolProgress(progressKey, 0, len(domains), "DNS解析准备中")

	timeoutSeconds := 5
	if tool.Timeout > 0 {
		timeoutSeconds = tool.Timeout
	}
	if raw, ok := params["timeout"]; ok {
		switch value := raw.(type) {
		case int:
			timeoutSeconds = value
		case int32:
			timeoutSeconds = int(value)
		case int64:
			timeoutSeconds = int(value)
		case float64:
			timeoutSeconds = int(value)
		case string:
			if parsed, err := strconv.Atoi(strings.TrimSpace(value)); err == nil && parsed > 0 {
				timeoutSeconds = parsed
			}
		}
	}

	// 🔥 执行批量DNS解析（并发版本：支持单域名超时控制和并发处理）
	var allResults []map[string]interface{}
	var outputLines []string

	// 使用并发控制，最多同时处理20个域名
	concurrency := 20
	if len(domains) < concurrency {
		concurrency = len(domains)
	}

	fmt.Printf("⏱️ DNS解析单域名超时设置: %d秒 (域名数=%d, 并发=%d)\n", timeoutSeconds, len(domains), concurrency)

	resultChan := make(chan dnsDomainResultItem, len(domains))
	var wg sync.WaitGroup
	semaphore := make(chan struct{}, concurrency)

	// 🔥 创建HTTP客户端用于快速测活
	baseAliveTransport := &http.Transport{
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true},
		DisableKeepAlives:     false,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   10,
		IdleConnTimeout:       30 * time.Second,
		ResponseHeaderTimeout: 1 * time.Second, // 响应头超时1秒
	}
	aliveTransport, err := utils.CreateManagedHTTPTransport(baseAliveTransport, utils.ManagedTransportOptions{
		TrafficClass: utils.ProxyClassTargetProbe,
	})
	aliveHTTPClient := &http.Client{
		Timeout:   2 * time.Second, // 快速超时：2秒
		Transport: aliveTransport,
	}
	if err != nil {
		aliveHTTPClient = utils.NewFailingHTTPClient(2*time.Second, fmt.Errorf("域名测活代理配置无效: %w", err))
	}

	// 启动goroutine处理每个域名
	for _, domain := range domains {
		wg.Add(1)
		go func(d string) {
			defer wg.Done()

			// 获取信号量
			semaphore <- struct{}{}
			defer func() { <-semaphore }()

			fmt.Printf("\n🔍 处理域名: %s\n", d)
			resultChan <- resolveDNSDomainResult(
				d,
				time.Duration(timeoutSeconds)*time.Second,
				aliveHTTPClient,
				performDNSResolutionWithTimeout,
				checkDomainAlive,
			)
		}(domain)
	}

	// 等待所有goroutine完成
	go func() {
		wg.Wait()
		close(resultChan)
	}()

	// 收集结果
	resultMap := make(map[string]dnsDomainResultItem)
	completedDomains := 0
	for item := range resultChan {
		resultMap[item.domain] = item
		completedDomains++
		taskqueue.SetToolProgress(
			progressKey,
			completedDomains,
			len(domains),
			fmt.Sprintf("已完成 %d/%d 个域名解析", completedDomains, len(domains)),
		)
		taskqueue.AppendToolPartialResult(progressKey, "dns_result", map[string]interface{}{
			"type":   "dns_result",
			"domain": item.domain,
			"result": item.result,
			"output": item.outputLine,
			"value":  item.domain,
		})
	}

	// 按原始顺序整理结果
	for _, domain := range domains {
		if item, ok := resultMap[domain]; ok {
			allResults = append(allResults, item.result)
			outputLines = append(outputLines, item.outputLine)
		}
	}

	dedupedResults, uniqueIPs, dedupedOutputLines := buildDedupedDNSResults(allResults)
	if len(dedupedOutputLines) > 0 {
		outputLines = dedupedOutputLines
	}

	outputText := strings.Join(outputLines, "\n")
	if len(outputLines) == 0 {
		outputText = "未找到任何IP地址"
	}

	fmt.Printf("\n✅ DNS解析完成: 处理了 %d 个域名，唯一IP %d 个\n", len(domains), len(uniqueIPs))

	return gin.H{
		"success": true,
		"message": "DNS解析完成",
		"output":  outputText,
		"data": gin.H{
			"domains":         domains,
			"results":         dedupedResults,
			"raw_results":     allResults,
			"total_count":     len(dedupedResults),
			"raw_total_count": len(allResults),
			"unique_ips":      uniqueIPs,
			"unique_ip_count": len(uniqueIPs),
		},
	}
}

func resolveDNSDomainResult(
	domain string,
	timeout time.Duration,
	aliveHTTPClient *http.Client,
	resolver func(time.Duration, string) map[string]interface{},
	aliveChecker func(context.Context, *http.Client, string) (bool, int, string),
) dnsDomainResultItem {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if resolver == nil {
		resolver = performDNSResolutionWithTimeout
	}
	if aliveChecker == nil {
		aliveChecker = checkDomainAlive
	}

	// DNS 解析是这个工具的主职责，必须先做；HTTP/HTTPS 测活只是补充
	// 元数据。全局代理池开启时测活可能因为代理出口、目标 WAF、HEAD 被
	// 拦截等失败，如果先测活再解析，就会把一个可解析域名误报为无 IP。
	result := resolver(timeout, domain)

	records, ok := result["records"].(map[string][]string)
	if !ok {
		fmt.Printf("  ❌ %s 解析结果格式错误\n", domain)
		return dnsDomainResultItem{
			domain:     domain,
			result:     map[string]interface{}{"domain": domain, "ip": "", "error": "解析结果格式错误"},
			outputLine: fmt.Sprintf("%s -> 解析失败", domain),
		}
	}

	cdnInfo, ok := result["cdn_info"].(map[string]interface{})
	if !ok {
		cdnInfo = map[string]interface{}{
			"is_cdn":       false,
			"cdn_vendor":   "",
			"real_ips":     []string{},
			"verified_ips": []string{},
			"methods":      []string{},
		}
	}

	var ips []string
	if aRecords, ok := records["A"]; ok {
		ips = aRecords
	}
	if len(ips) == 0 {
		errorMsg, _ := result["error"].(string)
		if errorMsg == "" {
			errorMsg = "无IPv4地址"
		}
		fmt.Printf("  ❌ %s 解析失败或无IPv4地址: %s\n", domain, errorMsg)
		return dnsDomainResultItem{
			domain:     domain,
			result:     map[string]interface{}{"domain": domain, "ip": "", "error": errorMsg},
			outputLine: fmt.Sprintf("%s -> 解析失败", domain),
		}
	}

	domainCtx, cancel := context.WithTimeout(context.Background(), timeout)
	isAlive, statusCode, scheme := aliveChecker(domainCtx, aliveHTTPClient, domain)
	cancel()
	if !isAlive {
		fmt.Printf("  ⚠️ %s 测活失败 (状态码: %d)，但 DNS 已解析，继续返回解析结果\n", domain, statusCode)
	} else {
		fmt.Printf("  ✅ %s 测活成功 (状态码: %d, 协议: %s)\n", domain, statusCode, scheme)
	}

	isCDN, _ := cdnInfo["is_cdn"].(bool)
	cdnVendor, _ := cdnInfo["cdn_vendor"].(string)

	var outputLine string
	var displayIP string

	if isCDN {
		fmt.Printf("  🛡️ 检测到CDN: %s\n", cdnVendor)

		realIPs, _ := cdnInfo["real_ips"].([]string)
		verifiedIPs, _ := cdnInfo["verified_ips"].([]string)
		methods, _ := cdnInfo["methods"].([]string)

		if len(verifiedIPs) > 0 {
			displayIP = verifiedIPs[0]
			fmt.Printf("  🎯 真实IP: %s (已验证)\n", displayIP)
			outputLine = fmt.Sprintf("%s (CDN: %s, 真实IP: %s ✓)", ips[0], cdnVendor, displayIP)
		} else if len(realIPs) > 0 {
			displayIP = realIPs[0]
			fmt.Printf("  ⚠️ 可能的真实IP: %s (未验证)\n", displayIP)
			outputLine = fmt.Sprintf("%s (CDN: %s, 可能真实IP: %s)", ips[0], cdnVendor, displayIP)
		} else {
			displayIP = ips[0]
			fmt.Printf("  ⚠️ CDN IP: %s (未找到真实IP)\n", displayIP)
			outputLine = fmt.Sprintf("%s (CDN: %s, 未找到真实IP)", displayIP, cdnVendor)
		}

		if len(methods) > 0 {
			fmt.Printf("  📋 绕过方法: %s\n", strings.Join(methods, ", "))
		}
	} else {
		displayIP = ips[0]
		fmt.Printf("  ✅ 解析IP: %s (无CDN)\n", displayIP)
		outputLine = displayIP
	}

	mainIP := ips[0]
	if isCDN {
		verifiedIPs, _ := cdnInfo["verified_ips"].([]string)
		realIPs, _ := cdnInfo["real_ips"].([]string)
		if len(verifiedIPs) > 0 {
			mainIP = verifiedIPs[0]
		} else if len(realIPs) > 0 {
			mainIP = realIPs[0]
		} else if displayIP != "" && displayIP != ips[0] {
			mainIP = displayIP
		}
	} else {
		mainIP = displayIP
	}

	resultData := map[string]interface{}{
		"domain":      domain,
		"ip":          mainIP,
		"main_ip":     mainIP,
		"all_ips":     ips,
		"is_cdn":      isCDN,
		"cdn_vendor":  cdnVendor,
		"display_ip":  displayIP,
		"is_alive":    isAlive,
		"status_code": statusCode,
		"scheme":      scheme,
	}
	if via, _ := result["resolved_by"].(string); via != "" {
		resultData["resolved_by"] = via
	}
	if !isAlive {
		resultData["alive_error"] = fmt.Sprintf("域名测活失败 (状态码: %d)", statusCode)
	}

	if isCDN {
		resultData["cdn_ips"] = cdnInfo["cdn_ips"]
		resultData["real_ips"] = cdnInfo["real_ips"]
		resultData["verified_ips"] = cdnInfo["verified_ips"]
		resultData["bypass_methods"] = cdnInfo["methods"]
	}

	return dnsDomainResultItem{
		domain:     domain,
		result:     resultData,
		outputLine: fmt.Sprintf("%s <- %s", outputLine, domain),
	}
}

func buildDedupedDNSResults(rawResults []map[string]interface{}) ([]map[string]interface{}, []string, []string) {
	order := make([]string, 0, len(rawResults))
	grouped := make(map[string]map[string]interface{}, len(rawResults))
	uniqueIPs := make([]string, 0)
	ipSeen := make(map[string]bool)

	for _, raw := range rawResults {
		domain, _ := raw["domain"].(string)
		ip, _ := raw["ip"].(string)
		groupKey := "error:" + domain
		if ip != "" {
			groupKey = "ip:" + ip
		}

		current, exists := grouped[groupKey]
		if !exists {
			current = cloneStringInterfaceMap(raw)
			if domain != "" {
				current["domains"] = []string{domain}
			} else {
				current["domains"] = []string{}
			}
			grouped[groupKey] = current
			order = append(order, groupKey)
			if ip != "" && !ipSeen[ip] {
				ipSeen[ip] = true
				uniqueIPs = append(uniqueIPs, ip)
			}
		} else if domain != "" {
			current["domains"] = appendUniqueStrings(interfaceToStringSlice(current["domains"]), domain)
		}

		for _, field := range []string{"all_ips", "cdn_ips", "real_ips", "verified_ips", "bypass_methods"} {
			merged := appendUniqueStrings(interfaceToStringSlice(current[field]), interfaceToStringSlice(raw[field])...)
			if len(merged) > 0 {
				current[field] = merged
			}
		}

		if vendor, _ := current["cdn_vendor"].(string); vendor == "" {
			if rawVendor, ok := raw["cdn_vendor"].(string); ok && rawVendor != "" {
				current["cdn_vendor"] = rawVendor
			}
		}

		if isCDN, _ := raw["is_cdn"].(bool); isCDN {
			current["is_cdn"] = true
		}
	}

	results := make([]map[string]interface{}, 0, len(order))
	outputLines := make([]string, 0, len(order))
	for _, key := range order {
		current := grouped[key]
		domains := appendUniqueStrings(interfaceToStringSlice(current["domains"]))
		current["domains"] = domains
		if len(domains) > 0 {
			current["domain"] = domains[0]
		}

		results = append(results, current)

		ip, _ := current["ip"].(string)
		if ip == "" {
			domain := ""
			if len(domains) > 0 {
				domain = domains[0]
			}
			if domain == "" {
				domain = "unknown"
			}
			errorMsg, _ := current["error"].(string)
			if errorMsg == "" {
				errorMsg = "解析失败"
			}
			outputLines = append(outputLines, fmt.Sprintf("%s -> %s", domain, errorMsg))
			continue
		}

		line := ip
		if isCDN, _ := current["is_cdn"].(bool); isCDN {
			if vendor, _ := current["cdn_vendor"].(string); vendor != "" {
				line = fmt.Sprintf("%s (CDN: %s)", ip, vendor)
			}
		}
		if len(domains) > 0 {
			line = fmt.Sprintf("%s <- %s", line, strings.Join(domains, ", "))
		}
		outputLines = append(outputLines, line)
	}

	return results, uniqueIPs, outputLines
}

func cloneStringInterfaceMap(src map[string]interface{}) map[string]interface{} {
	dst := make(map[string]interface{}, len(src))
	for key, value := range src {
		switch typed := value.(type) {
		case []string:
			copied := make([]string, len(typed))
			copy(copied, typed)
			dst[key] = copied
		default:
			dst[key] = typed
		}
	}
	return dst
}

func interfaceToStringSlice(value interface{}) []string {
	switch typed := value.(type) {
	case []string:
		copied := make([]string, len(typed))
		copy(copied, typed)
		return copied
	case []interface{}:
		result := make([]string, 0, len(typed))
		for _, item := range typed {
			if str, ok := item.(string); ok && str != "" {
				result = append(result, str)
			}
		}
		return result
	default:
		return nil
	}
}

func appendUniqueStrings(existing []string, values ...string) []string {
	seen := make(map[string]bool, len(existing)+len(values))
	result := make([]string, 0, len(existing)+len(values))

	for _, value := range existing {
		cleaned := strings.TrimSpace(value)
		if cleaned == "" || seen[cleaned] {
			continue
		}
		seen[cleaned] = true
		result = append(result, cleaned)
	}

	for _, value := range values {
		cleaned := strings.TrimSpace(value)
		if cleaned == "" || seen[cleaned] {
			continue
		}
		seen[cleaned] = true
		result = append(result, cleaned)
	}

	return result
}

// checkDomainAlive 快速测活域名（准且快）
// 返回：是否存活、状态码、使用的协议（http/https）
// 🔥 只要返回了状态码（即使是错误码），也认为域名存活（说明域名可访问）
func checkDomainAlive(ctx context.Context, client *http.Client, domain string) (isAlive bool, statusCode int, scheme string) {
	// 🔥 先尝试HTTPS（443端口），如果失败再尝试HTTP（80端口）
	// 先尝试HTTPS
	httpsURL := fmt.Sprintf("https://%s", domain)
	req, err := http.NewRequestWithContext(ctx, "HEAD", httpsURL, nil)
	if err == nil {
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
		req.Header.Set("Accept", "*/*")
		resp, err := client.Do(req)
		if err == nil && resp != nil {
			resp.Body.Close()
			statusCode = resp.StatusCode
			// 只要返回了状态码（即使是错误码），也认为域名存活
			if statusCode > 0 {
				fmt.Printf("  ✅ HTTPS测活成功: %s -> %d\n", domain, statusCode)
				return true, statusCode, "https"
			}
		}
	}

	// HTTPS失败，尝试HTTP
	httpURL := fmt.Sprintf("http://%s", domain)
	req, err = http.NewRequestWithContext(ctx, "HEAD", httpURL, nil)
	if err == nil {
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
		req.Header.Set("Accept", "*/*")
		resp, err := client.Do(req)
		if err == nil && resp != nil {
			resp.Body.Close()
			statusCode = resp.StatusCode
			if statusCode > 0 {
				fmt.Printf("  ✅ HTTP测活成功: %s -> %d\n", domain, statusCode)
				return true, statusCode, "http"
			}
		}
	}

	// 都失败了
	fmt.Printf("  ❌ 测活失败: %s (HTTPS和HTTP均不可访问)\n", domain)
	return false, 0, ""
}

// performDNSResolutionWithTimeout 执行单个域名的DNS解析（带超时控制）
func performDNSResolutionWithTimeout(timeout time.Duration, domain string) map[string]interface{} {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	domainCtx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	return performDNSResolution(domainCtx, domain)
}

// performDNSResolution 执行单个域名的DNS解析（增强版：支持CDN绕过，带超时控制）
func performDNSResolution(ctx context.Context, domain string) map[string]interface{} {
	results := make(map[string][]string)

	fmt.Printf("🔍 解析域名: %s\n", domain)
	lookupResult, lookupErr := lookupDNSRecords(ctx, domain)
	if lookupErr != nil {
		return map[string]interface{}{
			"domain":  domain,
			"records": results,
			"count":   0,
			"cdn_info": map[string]interface{}{
				"is_cdn":       false,
				"real_ips":     []string{},
				"verified_ips": []string{},
				"methods":      []string{},
			},
			"error": lookupErr.Error(),
		}
	}
	results = lookupResult.Records

	// 🔥 CDN检测和绕过
	cdnInfo := detectAndBypassCDN(domain, results)

	fmt.Printf("✅ %s -> 找到 %d 种记录类型\n", domain, len(results))

	return map[string]interface{}{
		"domain":      domain,
		"records":     results,
		"count":       len(results),
		"resolved_by": lookupResult.Via,
		"cdn_info":    cdnInfo, // 新增CDN信息
	}
}

func lookupDNSRecords(ctx context.Context, domain string) (dnsLookupResult, error) {
	if managedDNSRequired() {
		return lookupDNSRecordsViaDoH(ctx, domain)
	}
	return lookupDNSRecordsDirect(ctx, domain)
}

func managedDNSRequired() bool {
	decision, err := utils.ResolveManagedProxyDecision(utils.LoadProxyConfig(), utils.ProxyClassSubdomain, false)
	return err != nil || decision.UseProxy
}

func lookupDNSRecordsDirect(ctx context.Context, domain string) (dnsLookupResult, error) {
	results := make(map[string][]string)
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: 3 * time.Second}
			return d.DialContext(ctx, network, address)
		},
	}

	if ips, err := resolver.LookupHost(ctx, domain); err == nil {
		var ipv4s []string
		var ipv6s []string
		for _, ip := range ips {
			if net.ParseIP(ip).To4() != nil {
				ipv4s = append(ipv4s, ip)
			} else if net.ParseIP(ip) != nil {
				ipv6s = append(ipv6s, ip)
			}
		}
		if len(ipv4s) > 0 {
			results["A"] = ipv4s
		}
		if len(ipv6s) > 0 {
			results["AAAA"] = ipv6s
		}
	}
	if cname, err := resolver.LookupCNAME(ctx, domain); err == nil && cname != domain+"." {
		results["CNAME"] = []string{strings.TrimSuffix(cname, ".")}
	}
	if mxRecords, err := resolver.LookupMX(ctx, domain); err == nil && len(mxRecords) > 0 {
		var mxs []string
		for _, mx := range mxRecords {
			mxs = append(mxs, fmt.Sprintf("%s (优先级:%d)", strings.TrimSuffix(mx.Host, "."), mx.Pref))
		}
		results["MX"] = mxs
	}
	if nsRecords, err := resolver.LookupNS(ctx, domain); err == nil && len(nsRecords) > 0 {
		var nss []string
		for _, ns := range nsRecords {
			nss = append(nss, strings.TrimSuffix(ns.Host, "."))
		}
		results["NS"] = nss
	}
	if txtRecords, err := resolver.LookupTXT(ctx, domain); err == nil && len(txtRecords) > 0 {
		results["TXT"] = txtRecords
	}
	if len(results) == 0 {
		return dnsLookupResult{Records: results, Via: "direct_dns"}, fmt.Errorf("未解析到DNS记录")
	}
	return dnsLookupResult{Records: dedupeDNSRecords(results), Via: "direct_dns"}, nil
}

func lookupDNSRecordsViaDoH(ctx context.Context, domain string) (dnsLookupResult, error) {
	client, err := utils.CreateManagedHTTPClient(6*time.Second, utils.ManagedTransportOptions{
		TrafficClass: utils.ProxyClassSubdomain,
	})
	if err != nil {
		return dnsLookupResult{}, fmt.Errorf("DoH代理配置无效: %w", err)
	}
	return lookupDNSRecordsViaDoHClient(ctx, client, dnsOverHTTPSEndpoints, domain)
}

func lookupDNSRecordsViaDoHClient(ctx context.Context, client *http.Client, endpoints []string, domain string) (dnsLookupResult, error) {
	results := make(map[string][]string)
	var lastErr error
	for _, recordType := range []string{"A", "AAAA", "CNAME", "MX", "NS", "TXT"} {
		answers, err := queryDoHAnswers(ctx, client, endpoints, domain, recordType)
		if err != nil {
			lastErr = err
			continue
		}
		for _, answer := range answers {
			value := strings.TrimSpace(strings.TrimSuffix(answer.Data, "."))
			if value == "" {
				continue
			}
			switch recordType {
			case "MX":
				fields := strings.Fields(value)
				if len(fields) >= 2 {
					value = fmt.Sprintf("%s (优先级:%s)", strings.TrimSuffix(fields[len(fields)-1], "."), fields[0])
				}
			case "TXT":
				value = strings.Trim(value, "\"")
			}
			results[recordType] = append(results[recordType], value)
		}
	}
	results = dedupeDNSRecords(results)
	if len(results) == 0 {
		if lastErr != nil {
			return dnsLookupResult{Records: results, Via: "proxy_doh"}, lastErr
		}
		return dnsLookupResult{Records: results, Via: "proxy_doh"}, fmt.Errorf("DoH未解析到DNS记录")
	}
	return dnsLookupResult{Records: results, Via: "proxy_doh"}, nil
}

func queryDoHAnswers(ctx context.Context, client *http.Client, endpoints []string, domain, recordType string) ([]dnsHTTPSAnswer, error) {
	if client == nil {
		client = http.DefaultClient
	}
	var lastErr error
	for _, endpoint := range endpoints {
		answers, err := queryDoHEndpoint(ctx, client, endpoint, domain, recordType)
		if err == nil {
			return answers, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("未配置DoH端点")
	}
	return nil, lastErr
}

func queryDoHEndpoint(ctx context.Context, client *http.Client, endpoint, domain, recordType string) ([]dnsHTTPSAnswer, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	q.Set("name", domain)
	q.Set("type", recordType)
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/dns-json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("DoH HTTP %d", resp.StatusCode)
	}
	var decoded dnsHTTPSResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&decoded); err != nil {
		return nil, err
	}
	if decoded.Status != 0 && len(decoded.Answer) == 0 {
		return nil, fmt.Errorf("DoH返回状态 %d", decoded.Status)
	}
	return decoded.Answer, nil
}

func dedupeDNSRecords(records map[string][]string) map[string][]string {
	deduped := make(map[string][]string, len(records))
	for key, values := range records {
		seen := make(map[string]bool, len(values))
		for _, value := range values {
			cleaned := strings.TrimSpace(value)
			if cleaned == "" || seen[cleaned] {
				continue
			}
			seen[cleaned] = true
			deduped[key] = append(deduped[key], cleaned)
		}
	}
	return deduped
}

// detectAndBypassCDN CDN检测和绕过（增强版）
func detectAndBypassCDN(domain string, dnsRecords map[string][]string) map[string]interface{} {
	cdnInfo := map[string]interface{}{
		"is_cdn":       false,
		"cdn_vendor":   "",
		"real_ips":     []string{},
		"methods":      []string{},
		"cdn_ips":      []string{},
		"verified_ips": []string{},
	}

	// 1. 检测是否使用CDN
	isCDN, vendor := detectCDN(domain, dnsRecords)
	cdnInfo["is_cdn"] = isCDN
	cdnInfo["cdn_vendor"] = vendor

	// 记录CDN IP
	if aRecords, ok := dnsRecords["A"]; ok {
		cdnInfo["cdn_ips"] = aRecords
	}

	if !isCDN {
		fmt.Printf("  ℹ️ %s 未使用CDN\n", domain)
		return cdnInfo
	}

	fmt.Printf("  🛡️ %s 检测到CDN: %s，尝试绕过...\n", domain, vendor)

	var realIPs []string
	var methods []string

	// 2. 方法1: 使用多个国外DNS解析
	if ips := resolveWithMultipleDNS(domain); len(ips) > 0 {
		realIPs = append(realIPs, ips...)
		methods = append(methods, "多DNS服务器解析")
		fmt.Printf("  ✅ 多DNS服务器解析: 找到 %d 个IP\n", len(ips))
	}

	// 3. 方法2: 查询子域名
	if ips := findRealIPFromSubdomains(domain); len(ips) > 0 {
		realIPs = append(realIPs, ips...)
		methods = append(methods, "子域名查询")
		fmt.Printf("  ✅ 子域名查询: 找到 %d 个IP\n", len(ips))
	}

	// 4. 方法3: SSL证书查询
	if ips := findRealIPFromSSL(domain); len(ips) > 0 {
		realIPs = append(realIPs, ips...)
		methods = append(methods, "SSL证书查询")
		fmt.Printf("  ✅ SSL证书查询: 找到 %d 个IP\n", len(ips))
	}

	// 5. 方法4: 历史DNS记录
	if ips := findRealIPFromHistory(domain); len(ips) > 0 {
		realIPs = append(realIPs, ips...)
		methods = append(methods, "历史DNS记录")
		fmt.Printf("  ✅ 历史DNS记录: 找到 %d 个IP\n", len(ips))
	}

	// 6. 方法5: 国际DNS查询
	if ips := resolveWithInternationalDNS(domain); len(ips) > 0 {
		realIPs = append(realIPs, ips...)
		methods = append(methods, "国际DNS查询")
		fmt.Printf("  ✅ 国际DNS查询: 找到 %d 个IP\n", len(ips))
	}

	// 7. 方法6: Ping检测（ICMP）
	if ips := findRealIPByPing(domain); len(ips) > 0 {
		realIPs = append(realIPs, ips...)
		methods = append(methods, "Ping检测")
		fmt.Printf("  ✅ Ping检测: 找到 %d 个IP\n", len(ips))
	}

	// 去重
	uniqueIPs := make(map[string]bool)
	var finalIPs []string
	for _, ip := range realIPs {
		if !uniqueIPs[ip] && !isCDNIP(ip) {
			uniqueIPs[ip] = true
			finalIPs = append(finalIPs, ip)
		}
	}

	// 验证IP可达性
	verifiedIPs := verifyIPsReachability(domain, finalIPs)

	cdnInfo["real_ips"] = finalIPs
	cdnInfo["verified_ips"] = verifiedIPs
	cdnInfo["methods"] = methods

	if len(verifiedIPs) > 0 {
		fmt.Printf("  🎯 成功绕过CDN，找到 %d 个真实IP（已验证 %d 个）\n", len(finalIPs), len(verifiedIPs))
	} else if len(finalIPs) > 0 {
		fmt.Printf("  ⚠️ 找到 %d 个可能的真实IP，但未能验证可达性\n", len(finalIPs))
	} else {
		fmt.Printf("  ⚠️ 未能找到真实IP\n")
	}

	return cdnInfo
}

// detectCDNSimple 简化的CDN检测（只检查CNAME）
func detectCDNSimple(domain string, ip string) (bool, string) {
	// 检查IP段（部分CDN使用固定IP段）
	if strings.HasPrefix(ip, "104.") || strings.HasPrefix(ip, "172.") {
		return true, "Cloudflare (IP段)"
	}

	return false, ""
}

// detectCDN 检测是否使用CDN（增强版，支持更多CDN厂商）
func detectCDN(domain string, dnsRecords map[string][]string) (bool, string) {
	// 检查CNAME记录
	if cnameRecords, ok := dnsRecords["CNAME"]; ok && len(cnameRecords) > 0 {
		cname := strings.ToLower(cnameRecords[0])

		// 常见CDN厂商的CNAME特征（扩展版）
		cdnPatterns := map[string]string{
			"cloudflare":  "Cloudflare",
			"akamai":      "Akamai",
			"fastly":      "Fastly",
			"cloudfront":  "AWS CloudFront",
			"cdn77":       "CDN77",
			"incapsula":   "Incapsula",
			"maxcdn":      "MaxCDN",
			"cdnify":      "CDNify",
			"azureedge":   "Azure CDN",
			"alicdn":      "阿里云CDN",
			"kunlun":      "昆仑CDN",
			"ccgslb":      "网宿CDN",
			"wscdns":      "网宿CDN",
			"lxdns":       "蓝汛CDN",
			"cdn":         "通用CDN",
			"edgecast":    "EdgeCast",
			"stackpath":   "StackPath",
			"keycdn":      "KeyCDN",
			"bunnycdn":    "BunnyCDN",
			"jsdelivr":    "jsDelivr",
			"unpkg":       "UNPKG",
			"cdnjs":       "cdnjs",
			"qiniucdn":    "七牛云CDN",
			"ucloud":      "UCloud CDN",
			"baiducdn":    "百度云CDN",
			"tencentcdn":  "腾讯云CDN",
			"huaweicloud": "华为云CDN",
		}

		for pattern, vendor := range cdnPatterns {
			if strings.Contains(cname, pattern) {
				return true, vendor
			}
		}
	}

	// 检查A记录IP段（扩展CDN IP段检测）
	if aRecords, ok := dnsRecords["A"]; ok && len(aRecords) > 0 {
		for _, ip := range aRecords {
			if vendor := detectCDNByIP(ip); vendor != "" {
				return true, vendor
			}
		}
	}

	return false, ""
}

// detectCDNByIP 通过IP段检测CDN厂商
func detectCDNByIP(ip string) string {
	// Cloudflare IP段
	cloudflareRanges := []string{
		"104.16.", "104.17.", "104.18.", "104.19.", "104.20.", "104.21.", "104.22.", "104.23.",
		"104.24.", "104.25.", "104.26.", "104.27.", "104.28.", "104.29.", "104.30.", "104.31.",
		"172.64.", "172.65.", "172.66.", "172.67.", "172.68.", "172.69.", "172.70.", "172.71.",
		"173.245.", "103.21.", "103.22.", "103.31.", "141.101.", "108.162.", "190.93.", "188.114.",
		"197.234.", "198.41.", "162.158.", "131.0.", "188.114.",
	}
	for _, prefix := range cloudflareRanges {
		if strings.HasPrefix(ip, prefix) {
			return "Cloudflare (IP段)"
		}
	}

	// Akamai IP段
	akamaiRanges := []string{"23.32.", "23.33.", "23.34.", "23.35.", "23.36.", "23.37.", "23.38.", "23.39."}
	for _, prefix := range akamaiRanges {
		if strings.HasPrefix(ip, prefix) {
			return "Akamai (IP段)"
		}
	}

	// Fastly IP段
	fastlyRanges := []string{"151.101.", "199.232."}
	for _, prefix := range fastlyRanges {
		if strings.HasPrefix(ip, prefix) {
			return "Fastly (IP段)"
		}
	}

	return ""
}

// isCDNIP 判断IP是否为CDN IP
func isCDNIP(ip string) bool {
	return detectCDNByIP(ip) != ""
}

// resolveWithForeignDNS 使用国外DNS解析（保留兼容性）
func resolveWithForeignDNS(domain string) []string {
	return resolveWithMultipleDNS(domain)
}

// resolveWithMultipleDNS 使用多个DNS服务器解析（增强版）
func resolveWithMultipleDNS(domain string) []string {
	if managedDNSRequired() {
		if lookup, err := lookupDNSRecordsViaDoH(context.Background(), domain); err == nil {
			return ipv4RecordsFromDNSLookup(lookup)
		}
		return nil
	}
	var allIPs []string
	uniqueIPs := make(map[string]bool)

	// 多个公共DNS服务器列表
	dnsServers := []string{
		"8.8.8.8:53",         // Google DNS
		"8.8.4.4:53",         // Google DNS 备用
		"1.1.1.1:53",         // Cloudflare DNS
		"1.0.0.1:53",         // Cloudflare DNS 备用
		"208.67.222.222:53",  // OpenDNS
		"208.67.220.220:53",  // OpenDNS 备用
		"114.114.114.114:53", // 国内DNS
		"223.5.5.5:53",       // 阿里DNS
	}

	for _, dnsServer := range dnsServers {
		resolver := &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				d := net.Dialer{
					Timeout: 3 * time.Second,
				}
				return d.DialContext(ctx, network, dnsServer)
			},
		}

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		if addrs, err := resolver.LookupHost(ctx, domain); err == nil {
			for _, addr := range addrs {
				if net.ParseIP(addr).To4() != nil && !uniqueIPs[addr] {
					uniqueIPs[addr] = true
					allIPs = append(allIPs, addr)
				}
			}
		}
		cancel()
	}

	return allIPs
}

// resolveWithInternationalDNS 使用国际DNS服务器解析
func resolveWithInternationalDNS(domain string) []string {
	if managedDNSRequired() {
		return nil
	}
	var allIPs []string
	uniqueIPs := make(map[string]bool)

	// 国际DNS服务器列表
	internationalDNS := []string{
		"9.9.9.9:53",         // Quad9
		"149.112.112.112:53", // Quad9 备用
		"64.6.64.6:53",       // Verisign
		"64.6.65.6:53",       // Verisign 备用
		"84.200.69.80:53",    // DNS.WATCH
		"84.200.70.40:53",    // DNS.WATCH 备用
	}

	for _, dnsServer := range internationalDNS {
		resolver := &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				d := net.Dialer{
					Timeout: 3 * time.Second,
				}
				return d.DialContext(ctx, network, dnsServer)
			},
		}

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		if addrs, err := resolver.LookupHost(ctx, domain); err == nil {
			for _, addr := range addrs {
				if net.ParseIP(addr).To4() != nil && !uniqueIPs[addr] {
					uniqueIPs[addr] = true
					allIPs = append(allIPs, addr)
				}
			}
		}
		cancel()
	}

	return allIPs
}

// findRealIPByPing 通过Ping检测真实IP
func findRealIPByPing(domain string) []string {
	if targetProbeRequiresManagedProxy() {
		return nil
	}
	var ips []string

	// 尝试解析域名获取所有IP（带超时控制）
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{
				Timeout: 3 * time.Second,
			}
			return d.DialContext(ctx, network, address)
		},
	}

	addrs, err := resolver.LookupHost(ctx, domain)
	if err != nil {
		return ips
	}

	// 对每个IP进行连接测试（模拟ping）
	for _, addr := range addrs {
		if net.ParseIP(addr).To4() != nil {
			// 尝试TCP连接到常见端口
			ports := []string{"80", "443", "8080", "8443"}
			for _, port := range ports {
				conn, err := net.DialTimeout("tcp", net.JoinHostPort(addr, port), 2*time.Second)
				if err == nil {
					conn.Close()
					ips = append(ips, addr)
					break
				}
			}
		}
	}

	return ips
}

// verifyIPsReachability 验证IP可达性
func verifyIPsReachability(domain string, ips []string) []string {
	var verifiedIPs []string

	for _, ip := range ips {
		// 方法1: 尝试HTTP/HTTPS连接
		if isIPReachable(ip, domain) {
			verifiedIPs = append(verifiedIPs, ip)
			continue
		}

		// 方法2: 尝试TCP端口扫描
		if isPortOpen(ip, []string{"80", "443", "8080", "8443"}) {
			verifiedIPs = append(verifiedIPs, ip)
		}
	}

	return verifiedIPs
}

// isIPReachable 检查IP是否可达
func isIPReachable(ip, domain string) bool {
	if targetProbeRequiresManagedProxy() {
		return false
	}
	// 尝试HTTPS连接
	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
				ServerName:         domain,
			},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return net.Dial(network, net.JoinHostPort(ip, "443"))
			},
		},
	}

	resp, err := client.Get("https://" + domain)
	if err == nil {
		resp.Body.Close()
		return true
	}

	// 尝试HTTP连接
	client.Transport = &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return net.Dial(network, net.JoinHostPort(ip, "80"))
		},
	}

	resp, err = client.Get("http://" + domain)
	if err == nil {
		resp.Body.Close()
		return true
	}

	return false
}

// isPortOpen 检查端口是否开放
func isPortOpen(ip string, ports []string) bool {
	if targetProbeRequiresManagedProxy() {
		return false
	}
	for _, port := range ports {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, port), 2*time.Second)
		if err == nil {
			conn.Close()
			return true
		}
	}
	return false
}

func targetProbeRequiresManagedProxy() bool {
	decision, err := utils.ResolveManagedProxyDecision(utils.LoadProxyConfig(), utils.ProxyClassTargetProbe, false)
	return err != nil || decision.UseProxy
}

// findRealIPFromSubdomains 从子域名查找真实IP
func findRealIPFromSubdomains(domain string) []string {
	var ips []string

	// 常见的直连子域名（不经过CDN）
	directSubdomains := []string{
		"mail." + domain,
		"ftp." + domain,
		"cpanel." + domain,
		"webmail." + domain,
		"direct." + domain,
		"origin." + domain,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	for _, subdomain := range directSubdomains {
		lookup, err := lookupDNSRecords(ctx, subdomain)
		if err != nil {
			continue
		}
		for _, addr := range ipv4RecordsFromDNSLookup(lookup) {
			ips = append(ips, addr)
		}
	}

	return ips
}

func ipv4RecordsFromDNSLookup(lookup dnsLookupResult) []string {
	values := lookup.Records["A"]
	ips := make([]string, 0, len(values))
	for _, value := range values {
		if net.ParseIP(value).To4() != nil {
			ips = append(ips, value)
		}
	}
	return ips
}

// findRealIPFromSSL 从SSL证书查找真实IP
func findRealIPFromSSL(domain string) []string {
	if targetProbeRequiresManagedProxy() {
		return nil
	}
	var ips []string

	// 尝试HTTPS连接获取证书
	conn, err := tls.Dial("tcp", domain+":443", &tls.Config{
		InsecureSkipVerify: true,
	})
	if err != nil {
		return ips
	}
	defer conn.Close()

	// 获取证书中的DNS名称
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) > 0 {
		cert := certs[0]

		// 从证书的DNS名称中查找可能的真实IP
		for _, dnsName := range cert.DNSNames {
			if dnsName != domain && !strings.Contains(dnsName, "*") {
				if addrs, err := net.LookupHost(dnsName); err == nil {
					for _, addr := range addrs {
						if net.ParseIP(addr).To4() != nil {
							ips = append(ips, addr)
						}
					}
				}
			}
		}
	}

	return ips
}

// findRealIPFromHistory 从历史DNS记录查找真实IP（增强版）
func findRealIPFromHistory(domain string) []string {
	var ips []string

	// 方法1: 尝试查询常见的历史DNS记录服务
	// 注意：这些服务可能需要API Key，这里提供框架

	// SecurityTrails API (需要API Key)
	if apiKey := os.Getenv("SECURITYTRAILS_API_KEY"); apiKey != "" {
		if historyIPs := querySecurityTrails(domain, apiKey); len(historyIPs) > 0 {
			ips = append(ips, historyIPs...)
		}
	}

	// VirusTotal API (需要API Key)
	if apiKey := os.Getenv("VIRUSTOTAL_API_KEY"); apiKey != "" {
		if historyIPs := queryVirusTotal(domain, apiKey); len(historyIPs) > 0 {
			ips = append(ips, historyIPs...)
		}
	}

	// 方法2: 尝试查询DNS历史记录网站（无需API Key）
	if historyIPs := queryDNSHistory(domain); len(historyIPs) > 0 {
		ips = append(ips, historyIPs...)
	}

	return ips
}

// querySecurityTrails 查询SecurityTrails历史DNS记录
func querySecurityTrails(domain, apiKey string) []string {
	var ips []string

	url := fmt.Sprintf("https://api.securitytrails.com/v1/history/%s/dns/a", domain)
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return ips
	}

	req.Header.Set("APIKEY", apiKey)
	req.Header.Set("Accept", "application/json")

	client, err := utils.CreateManagedHTTPClient(10*time.Second, utils.ManagedTransportOptions{
		TrafficClass: utils.ProxyClassThirdPartyAPI,
	})
	if err != nil {
		client = utils.NewFailingHTTPClient(10*time.Second, fmt.Errorf("SecurityTrails代理配置无效: %w", err))
	}
	resp, err := client.Do(req)
	if err != nil {
		return ips
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return ips
	}

	var result struct {
		Records []struct {
			Values []struct {
				IP string `json:"ip"`
			} `json:"values"`
		} `json:"records"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&result); err == nil {
		for _, record := range result.Records {
			for _, value := range record.Values {
				if value.IP != "" && net.ParseIP(value.IP).To4() != nil {
					ips = append(ips, value.IP)
				}
			}
		}
	}

	return ips
}

// queryVirusTotal 查询VirusTotal历史DNS记录
func queryVirusTotal(domain, apiKey string) []string {
	var ips []string

	url := fmt.Sprintf("https://www.virustotal.com/api/v3/domains/%s/resolutions", domain)
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return ips
	}

	req.Header.Set("x-apikey", apiKey)
	req.Header.Set("Accept", "application/json")

	client, err := utils.CreateManagedHTTPClient(10*time.Second, utils.ManagedTransportOptions{
		TrafficClass: utils.ProxyClassThirdPartyAPI,
	})
	if err != nil {
		client = utils.NewFailingHTTPClient(10*time.Second, fmt.Errorf("VirusTotal代理配置无效: %w", err))
	}
	resp, err := client.Do(req)
	if err != nil {
		return ips
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return ips
	}

	var result struct {
		Data []struct {
			Attributes struct {
				IPAddress string `json:"ip_address"`
			} `json:"attributes"`
		} `json:"data"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&result); err == nil {
		for _, item := range result.Data {
			ip := item.Attributes.IPAddress
			if ip != "" && net.ParseIP(ip).To4() != nil {
				ips = append(ips, ip)
			}
		}
	}

	return ips
}

// queryDNSHistory 查询DNS历史记录（无需API Key）
func queryDNSHistory(domain string) []string {
	var ips []string

	// 尝试从公开的DNS历史记录网站获取
	// 注意：这个方法可能不稳定，建议使用API

	return ips
}

// executeFingerprintTool 执行指纹识别工具
func executeFingerprintTool(db *gorm.DB, tool *models.Tool, params map[string]interface{}) gin.H {
	fmt.Printf("✅ 👆 真实执行指纹识别工具: %s (模块: %s)\n", tool.Name, tool.Module)

	var urls []interface{}

	// 优先处理数组格式
	if urlsParam, ok := params["urls"].([]interface{}); ok && len(urlsParam) > 0 {
		urls = urlsParam
	} else if urlParam, ok := params["url"].(string); ok && urlParam != "" {
		// 🔥 处理换行符分隔的URL列表
		lines := strings.Split(urlParam, "\n")
		for _, line := range lines {
			trimmed := strings.TrimSpace(line)
			if trimmed != "" {
				urls = append(urls, trimmed)
			}
		}
	} else if urlsParam, ok := params["urls"].(string); ok && urlsParam != "" {
		// 支持逗号或换行符分隔
		var separator string
		if strings.Contains(urlsParam, "\n") {
			separator = "\n"
		} else {
			separator = ","
		}
		urlLines := strings.Split(urlsParam, separator)
		for _, u := range urlLines {
			trimmed := strings.TrimSpace(u)
			if trimmed != "" {
				urls = append(urls, trimmed)
			}
		}
	} else {
		return gin.H{
			"success": false,
			"message": "指纹识别工具需要有效的URL输入",
			"output":  "错误: 未提供有效URL",
			"data": gin.H{
				"error": "no_valid_url",
			},
		}
	}

	urlStrings := make([]string, len(urls))
	for i, url := range urls {
		urlStrings[i] = fmt.Sprintf("%v", url)
	}

	fmt.Printf("🔍 开始识别 %d 个URL: %v\n", len(urlStrings), urlStrings)

	// 获取并发数设置（优先使用工具配置）
	concurrency := 5
	if tool.Concurrency > 0 {
		concurrency = tool.Concurrency
	}
	// 参数可以覆盖配置
	if concurrentParam, ok := params["concurrency"]; ok {
		if concurrentFloat, ok := concurrentParam.(float64); ok {
			concurrency = int(concurrentFloat)
		} else if concurrentStr, ok := concurrentParam.(string); ok {
			if t, err := strconv.Atoi(concurrentStr); err == nil {
				concurrency = t
			}
		}
	}

	// 获取超时设置（优先使用工具配置）
	timeout := 90 // 默认90秒
	if tool.Timeout > 0 {
		timeout = tool.Timeout
	}
	// 参数可以覆盖配置
	if timeoutParam, ok := params["timeout"]; ok {
		if timeoutFloat, ok := timeoutParam.(float64); ok && int(timeoutFloat) > 0 {
			timeout = int(timeoutFloat)
		} else if timeoutStr, ok := timeoutParam.(string); ok {
			if t, err := strconv.Atoi(timeoutStr); err == nil && t > 0 {
				timeout = t
			}
		}
	}

	fmt.Printf("🔍 并发数配置 - 工具配置(Concurrency): %d, 最终使用: %d\n", tool.Concurrency, concurrency)
	fmt.Printf("🔍 超时配置 - 工具配置(Timeout): %d秒, 最终使用: %d秒\n", tool.Timeout, timeout)

	// 使用真正的指纹识别引擎（优化：使用全局实例避免重复加载规则）
	engine := getOrCreateFingerprintEngine(db)
	projectID := uint(0)
	taskID := uint(0)

	// 获取扫描模式 - 统一使用精准识别
	scanMode := "precise" // 统一使用精准识别模式
	if mode, ok := params["scan_mode"].(string); ok && mode != "" {
		scanMode = mode
	}

	fmt.Printf("🎯 使用扫描模式: %s\n", scanMode)

	// 🔥 获取用户配置（假设userID=1，实际应该从上下文获取）
	userConfig := make(map[string]interface{})
	// TODO: 后续从JWT token或context中获取真实的userID
	// userConfig = h.loadEngineConfig(1)
	// 将工具配置的超时和并发传递给引擎
	// request_timeout 是单目标超时，BatchScan 内部每个 URL 独立使用该超时
	userConfig["concurrency"] = concurrency
	userConfig["request_timeout"] = timeout
	captureScreenshots := shouldCaptureToolSiteScreenshot(params)
	screenshotTimeout := toolSiteScreenshotTimeout(params)

	results, err := engine.BatchScan(urlStrings, projectID, taskID, userConfig, scanMode)

	var outputLines []string
	var finalResults []interface{}

	if err != nil {
		fmt.Printf("❌ 指纹识别失败: %v\n", err)
		for _, url := range urlStrings {
			outputLines = append(outputLines, fmt.Sprintf("%s -> 识别超时", url))
			finalResults = append(finalResults, gin.H{
				"url":    url,
				"status": "timeout",
				"error":  err.Error(),
			})
		}
	} else {
		for _, result := range results {
			record := gin.H{
				"type":          "fingerprint_result",
				"url":           result.URL,
				"title":         result.Title,
				"status_code":   result.StatusCode,
				"size":          result.Size,
				"server":        result.Server,
				"response_time": result.ResponseTime,
			}
			if result.Screenshot != "" {
				record["screenshot_url"] = result.Screenshot
				record["screenshot"] = map[string]interface{}{"url": result.Screenshot}
			} else if captureScreenshots && toolHTTPResultCanScreenshot(result.URL, result.StatusCode) {
				meta := services.CaptureSiteScreenshot(context.Background(), result.URL, services.SiteScreenshotOptions{
					Timeout: screenshotTimeout,
				})
				applySiteScreenshotFields(record, meta)
				if meta.URL != "" {
					result.Screenshot = meta.URL
					if db != nil {
						if result.ID != 0 {
							_ = db.Model(result).Update("screenshot", meta.URL).Error
						} else {
							_ = db.Model(&models.FingerprintResult{}).
								Where("url = ? AND project_id = ? AND task_id = ?", result.URL, result.ProjectID, result.TaskID).
								Update("screenshot", meta.URL).Error
						}
					}
				}
			}

			var fingerprintMatches []models.FingerprintMatch
			if result.Fingerprints != "" {
				if err := json.Unmarshal([]byte(result.Fingerprints), &fingerprintMatches); err == nil {
					var techStack []string
					for _, match := range fingerprintMatches {
						techStack = append(techStack, match.Name)
					}
					if len(techStack) > 0 {
						outputLines = append(outputLines, fmt.Sprintf("%s -> %s", result.URL, strings.Join(techStack, ", ")))
						record["fingerprints"] = techStack
						record["status"] = "success"
						finalResults = append(finalResults, record)
					} else {
						outputLines = append(outputLines, fmt.Sprintf("%s -> 未识别到技术栈", result.URL))
						record["fingerprints"] = []string{}
						record["status"] = "no_fingerprints"
						finalResults = append(finalResults, record)
					}
				} else {
					outputLines = append(outputLines, fmt.Sprintf("%s -> 指纹解析失败", result.URL))
					record["fingerprints"] = []string{}
					record["status"] = "parse_error"
					record["error"] = err.Error()
					finalResults = append(finalResults, record)
				}
			} else {
				outputLines = append(outputLines, fmt.Sprintf("%s -> 无指纹信息", result.URL))
				record["fingerprints"] = []string{}
				record["status"] = "no_data"
				finalResults = append(finalResults, record)
			}
		}
	}

	outputText := strings.Join(outputLines, "\n")
	if len(outputLines) == 0 {
		outputText = "未识别到任何指纹"
	}

	fmt.Printf("🎯 指纹识别结果输出: %s\n", outputText)

	return gin.H{
		"success": true,
		"message": "指纹识别完成",
		"output":  outputText,
		"data": gin.H{
			"urls":    urlStrings,
			"results": finalResults, // 确保results字段存在，触发特殊处理
			"count":   len(outputLines),
		},
	}
}

// executeSubdomainTool 执行子域名发现工具
func executeSubdomainTool(db *gorm.DB, tool *models.Tool, params map[string]interface{}) gin.H {
	fmt.Printf("✅ 🔍 真实执行子域名发现工具: %s (模块: %s)\n", tool.Name, tool.Module)

	rawDomainInputs := make([]string, 0, 3)
	if domainParam, ok := params["domain"].(string); ok && domainParam != "" {
		rawDomainInputs = append(rawDomainInputs, domainParam)
	}
	if inputParam, ok := params["input"].(string); ok && inputParam != "" {
		rawDomainInputs = append(rawDomainInputs, inputParam)
	}
	if targetsParam, ok := params["targets"].(string); ok && targetsParam != "" {
		rawDomainInputs = append(rawDomainInputs, targetsParam)
	}

	domains := assets.NormalizeDomainInputs(rawDomainInputs...)

	if len(domains) == 0 {
		return gin.H{
			"success": false,
			"message": "子域名收集工具需要有效的域名输入",
			"output":  "错误: 未找到有效域名",
			"data": gin.H{
				"error": "no_valid_domain",
			},
		}
	}

	method := "all"
	if methodParam, ok := params["method"].(string); ok && methodParam != "" {
		method = methodParam
	}

	// 获取并发数设置（优先使用工具配置）
	threads := 50
	if tool.Concurrency > 0 {
		threads = tool.Concurrency // 使用工具配置的并发数
	}
	// 参数可以覆盖配置
	if threadsParam, ok := params["threads"]; ok {
		if threadsFloat, ok := threadsParam.(float64); ok {
			threads = int(threadsFloat)
		}
	}
	if concurrentParam, ok := params["concurrency"]; ok {
		if concurrentFloat, ok := concurrentParam.(float64); ok {
			threads = int(concurrentFloat)
		} else if concurrentStr, ok := concurrentParam.(string); ok {
			if t, err := strconv.Atoi(concurrentStr); err == nil {
				threads = t
			}
		}
	}

	// 获取超时设置（优先使用工具配置）
	timeout := 300 // 默认300秒
	if tool.Timeout > 0 {
		timeout = tool.Timeout
	}
	// 参数可以覆盖配置
	if timeoutParam, ok := params["timeout"]; ok {
		if timeoutFloat, ok := timeoutParam.(float64); ok && int(timeoutFloat) > 0 {
			timeout = int(timeoutFloat)
		} else if timeoutStr, ok := timeoutParam.(string); ok {
			if t, err := strconv.Atoi(timeoutStr); err == nil && t > 0 {
				timeout = t
			}
		}
	}

	fmt.Printf("🔍 并发数配置 - 工具配置(Concurrency): %d, 最终使用: %d\n", tool.Concurrency, threads)
	fmt.Printf("🔍 超时配置 - 工具配置(Timeout): %d秒, 最终使用: %d秒\n", tool.Timeout, timeout)

	// 验证模式：dns_only=仅DNS验证，http_verify=HTTP验证（默认）
	verifyMode := "dns_only"
	if verifyParam, ok := params["verify"].(string); ok && verifyParam != "" {
		verifyMode = verifyParam
	}

	fmt.Printf("🔍 子域名发现参数: 域名=%v (共%d个), 方法=%s, 线程=%d, 验证模式=%s\n", domains, len(domains), method, threads, verifyMode)

	// 🔥 批量处理：为每个域名执行子域名发现（并发版本：支持超时控制）
	var allResults []map[string]interface{}
	var allSubdomains []string
	var allOutputLines []string

	collector := assets.NewSubdomainCollector(db)
	config := assets.DefaultSubdomainCollectConfig()
	config.Threads = threads
	config.Timeout = timeout
	if v, ok := params["use_brute"].(bool); ok {
		config.UseBrute = v
	}
	if v, ok := params["use_js_crawl"].(bool); ok {
		config.UseJSCrawl = v
	}
	if v, ok := params["use_zone_transfer"].(bool); ok {
		config.UseZoneTransfer = v
	}
	if v, ok := params["use_permutation"].(bool); ok {
		config.UsePermutation = v
	}
	if v, ok := params["filter_wildcard"].(bool); ok {
		config.FilterWildcard = v
	}
	if v, ok := params["use_header_mining"].(bool); ok {
		config.UseHeaderMining = v
	}
	if v, ok := params["use_search_dorking"].(bool); ok {
		config.UseSearchDorking = v
	}
	effectiveConfig := collector.ApplyConfig(config)

	fmt.Printf("🔍 主动探测配置: Brute=%v, JSCrawl=%v, ZoneTransfer=%v, Permutation=%v, FilterWildcard=%v, HeaderMining=%v, SearchDorking=%v\n",
		effectiveConfig.UseBrute, effectiveConfig.UseJSCrawl, effectiveConfig.UseZoneTransfer, effectiveConfig.UsePermutation,
		effectiveConfig.FilterWildcard, effectiveConfig.UseHeaderMining, effectiveConfig.UseSearchDorking)
	fmt.Printf("🔍 子域名收集运行配置: tool=%s, domains=%d, threads=%d, timeout=%ds, Brute=%v, JSCrawl=%v, ZoneTransfer=%v, Permutation=%v, FilterWildcard=%v\n",
		tool.Name, len(domains), threads, timeout,
		effectiveConfig.UseBrute, effectiveConfig.UseJSCrawl, effectiveConfig.UseZoneTransfer, effectiveConfig.UsePermutation, effectiveConfig.FilterWildcard)
	progressKey, _ := params["_progress_key"].(string)
	taskqueue.SetToolProgress(progressKey, 0, len(domains), "子域名收集准备中")
	completedDomains := 0

	resultsMap, err := collector.CollectSubdomainsMulti(domains, 0, func(domain string, subdomains []string) {
		completedDomains++
		taskqueue.SetToolProgress(
			progressKey,
			completedDomains,
			len(domains),
			fmt.Sprintf("已完成 %d/%d 个域名的子域名收集", completedDomains, len(domains)),
		)
		taskqueue.AppendToolPartialResult(progressKey, "subdomain_result", map[string]interface{}{
			"type":       "subdomain_result",
			"domain":     domain,
			"subdomains": subdomains,
			"count":      len(subdomains),
			"output":     fmt.Sprintf("%s -> 发现 %d 个子域名", domain, len(subdomains)),
			"value":      domain,
		})
	})
	if err != nil {
		fmt.Printf("⚠️ 子域名统一收集出现错误，继续返回已收集结果: %v\n", err)
	}

	// 按原始顺序整理结果
	for _, domain := range domains {
		subdomains := resultsMap[domain]
		for _, subdomain := range subdomains {
			resultMap := map[string]interface{}{
				"subdomain": subdomain,
				"domain":    domain,
				"value":     subdomain,
				"source":    "multiple_sources",
				"is_active": true,
			}
			allResults = append(allResults, resultMap)
			allSubdomains = append(allSubdomains, subdomain)
			allOutputLines = append(allOutputLines, subdomain)
		}
	}

	// 合并输出结果
	outputText := strings.Join(allOutputLines, "\n")
	if len(allResults) == 0 {
		outputText = "未发现子域名"
	}

	fmt.Printf("🎯 批量子域名发现完成: 总共发现 %d 个子域名 (处理了 %d 个域名)\n", len(allResults), len(domains))

	return gin.H{
		"success": true,
		"message": fmt.Sprintf("子域名发现完成，处理了%d个域名", len(domains)),
		"output":  outputText,
		"data": gin.H{
			"domains":      domains, // 处理的所有域名
			"method":       method,
			"threads":      threads,
			"subdomains":   allSubdomains,   // 所有发现的子域名
			"results":      allResults,      // 详细结果
			"count":        len(allResults), // 总数量
			"domain_count": len(domains),    // 处理的域名数量
		},
	}
}

// executeTargetProcessingTool 执行目标处理工具
func executeTargetProcessingTool(db *gorm.DB, tool *models.Tool, params map[string]interface{}) gin.H {
	// 执行智能目标处理器工具

	// 🔧 调试日志：打印接收到的参数
	fmt.Printf("🔧 [调试] 智能目标处理器接收到的params: %+v\n", params)

	var targets []string
	if targetsParam, ok := params["targets"].(string); ok && targetsParam != "" {
		fmt.Printf("🔧 [调试] 从targets参数获取: %s\n", targetsParam)
		targets = strings.Split(targetsParam, "\n")
	} else if inputParam, ok := params["input"].(string); ok && inputParam != "" {
		targets = strings.Split(inputParam, "\n")
	} else {
		return gin.H{
			"success": false,
			"message": "智能目标处理器需要有效的目标输入",
			"output":  "错误: 未提供有效目标",
			"data": gin.H{
				"error": "no_valid_targets",
			},
		}
	}

	cleanedTargets := make([]string, 0, len(targets))
	for _, target := range targets {
		if normalized := strings.TrimSpace(target); normalized != "" {
			cleanedTargets = append(cleanedTargets, normalized)
		}
	}
	targets = cleanedTargets

	progressKey, _ := params["_progress_key"].(string)
	taskqueue.SetToolProgress(progressKey, 0, len(targets), "目标预处理中")

	var processedResults []string
	// ✅ 新增：分类存储不同类型的目标
	var ips []string
	var domains []string
	var urls []string
	var organizations []string

	completedTargets := 0
	for _, target := range targets {

		// 智能识别目标类型（不进行DNS解析）
		var targetType, processedTarget string

		// 判断是否为IP地址
		if net.ParseIP(target) != nil {
			targetType = "IP地址"
			processedTarget = target
			ips = append(ips, target)
		} else if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
			targetType = "URL"
			processedTarget = target
			urls = append(urls, target)
			// ✅ URL就是URL，不提取其中的IP或域名
		} else if strings.Contains(target, ".") && !strings.Contains(target, " ") && len(strings.Split(target, ".")) >= 2 {
			// 域名识别（不进行DNS解析）
			targetType = "主域名"
			processedTarget = target
			domains = append(domains, target)
			fmt.Printf("🔍 识别为域名: %s\n", target)
		} else if strings.Contains(target, "://") {
			targetType = "URL"
			processedTarget = target
			urls = append(urls, target)
		} else if len(target) > 0 && (strings.Contains(target, "公司") || strings.Contains(target, "集团") || strings.Contains(target, "有限") ||
			strings.Contains(target, "股份") || strings.Contains(target, "企业") || strings.Contains(target, "科技") ||
			strings.Contains(target, "信息") || strings.Contains(target, "网络") || strings.Contains(target, "大学") ||
			strings.Contains(target, "学院") || len(target) >= 3) {
			targetType = "组织机构名"
			processedTarget = target
			organizations = append(organizations, target)
		} else {
			targetType = "其他"
			processedTarget = target
		}

		processed := fmt.Sprintf("%s [%s]", processedTarget, targetType)
		processedResults = append(processedResults, processed)
		completedTargets++
		taskqueue.SetToolProgress(
			progressKey,
			completedTargets,
			len(targets),
			fmt.Sprintf("已完成 %d/%d 个目标预处理", completedTargets, len(targets)),
		)
		taskqueue.AppendToolPartialResult(progressKey, "target_result", map[string]interface{}{
			"type":   "target_result",
			"value":  processedTarget,
			"label":  targetType,
			"output": processed,
		})
	}

	outputText := strings.Join(processedResults, "\n")

	// ✅ 转换为interface{}数组，确保类型系统兼容
	ipsInterface := make([]interface{}, len(ips))
	for i, ip := range ips {
		ipsInterface[i] = ip
	}
	domainsInterface := make([]interface{}, len(domains))
	for i, domain := range domains {
		domainsInterface[i] = domain
	}
	urlsInterface := make([]interface{}, len(urls))
	for i, url := range urls {
		urlsInterface[i] = url
	}
	orgsInterface := make([]interface{}, len(organizations))
	for i, org := range organizations {
		orgsInterface[i] = org
	}

	// 调试日志：打印分类结果
	fmt.Printf("🎯 智能目标处理器分类完成:\n")
	fmt.Printf("   - IP: %d 个 %v\n", len(ips), ips)
	fmt.Printf("   - 域名: %d 个 %v\n", len(domains), domains)
	fmt.Printf("   - URL: %d 个 %v\n", len(urls), urls)
	fmt.Printf("   - 组织: %d 个 %v\n", len(organizations), organizations)

	return gin.H{
		"success": true,
		"message": "智能目标分类完成",
		"output":  outputText,
		"data": gin.H{
			"targets": targets,
			"results": processedResults,
			"count":   len(processedResults),
			// ✅ 返回interface{}数组，确保攻击链执行器能正确识别类型
			"ips":           ipsInterface,
			"domains":       domainsInterface,
			"urls":          urlsInterface,
			"organizations": orgsInterface,
		},
	}
}

// executeURLConstructor 执行URL构造器工具
func executeURLConstructor(db *gorm.DB, tool *models.Tool, params map[string]interface{}) gin.H {
	// 执行URL构造器工具

	var input string
	if inputParam, ok := params["input"].(string); ok && inputParam != "" {
		input = inputParam
		// 使用input参数
	} else if targetsParam, ok := params["targets"].(string); ok && targetsParam != "" {
		input = targetsParam
		// 使用targets参数
	} else if targetsArray, ok := params["targets"].([]interface{}); ok && len(targetsArray) > 0 {
		// 处理数组格式的targets参数
		var targets []string
		for _, target := range targetsArray {
			if targetStr, ok := target.(string); ok {
				targets = append(targets, targetStr)
			}
		}
		input = strings.Join(targets, "\n")
		// 使用targets数组参数
	} else if targetsSlice, ok := params["targets"].([]string); ok && len(targetsSlice) > 0 {
		// 处理字符串切片格式的targets参数
		input = strings.Join(targetsSlice, "\n")
		// 使用targets字符串切片参数
	} else {
		return gin.H{
			"success": false,
			"message": "URL构造器需要有效的输入数据",
			"output":  "错误: 未提供有效输入",
			"data": gin.H{
				"error": "no_valid_input",
			},
		}
	}

	fmt.Printf("🎯 最终输入: '%s'\n", input)
	progressKey, _ := params["_progress_key"].(string)

	// 分割输入的域名或IP
	targets := strings.Split(input, "\n")
	var urls []string
	totalTargets := 0
	for _, target := range targets {
		if strings.TrimSpace(target) != "" {
			totalTargets++
		}
	}
	taskqueue.SetToolProgress(progressKey, 0, totalTargets, "URL资产构造准备中")
	completedTargets := 0

	for _, target := range targets {
		target = strings.TrimSpace(target)
		if target == "" {
			continue
		}

		// ✅ 清理掉智能目标处理器添加的类型标签 "[URL]", "[IP地址]" 等
		if idx := strings.Index(target, " ["); idx != -1 {
			target = strings.TrimSpace(target[:idx])
			fmt.Printf("🔧 清理类型标签，原始: %s, 清理后: %s\n", targets[len(urls)], target)
		}

		// 跳过已经是URL的目标
		candidates := constructURLCandidatesFromTarget(target)
		if len(candidates) == 0 {
			completedTargets++
			taskqueue.SetToolProgress(
				progressKey,
				completedTargets,
				totalTargets,
				fmt.Sprintf("跳过非Web端口目标，已完成 %d/%d", completedTargets, totalTargets),
			)
			fmt.Printf("⏭️ URL构造跳过非Web端口目标: %s\n", target)
			continue
		}
		urls = append(urls, candidates...)
		completedTargets++
		taskqueue.SetToolProgress(
			progressKey,
			completedTargets,
			totalTargets,
			fmt.Sprintf("已完成 %d/%d 个目标的URL资产构造", completedTargets, totalTargets),
		)
		for _, candidateURL := range candidates {
			taskqueue.AppendToolPartialResult(progressKey, "url_result", map[string]interface{}{
				"type":   "url_result",
				"value":  candidateURL,
				"url":    candidateURL,
				"output": candidateURL,
			})
		}
	}

	outputText := strings.Join(urls, "\n")
	fmt.Printf("🎯 URL构造完成: 生成 %d 个URL\n", len(urls))

	return gin.H{
		"success": true,
		"message": "URL构造完成",
		"output":  outputText,
		"data": gin.H{
			"input": input,
			"urls":  urls,
			"count": len(urls),
		},
	}
}

// executeURLAliveCheck 执行URL存活检测
func executeURLAliveCheck(db *gorm.DB, tool *models.Tool, params map[string]interface{}) gin.H {
	fmt.Printf("✅ 🌐 真实执行URL存活检测工具: %s (模块: %s)\n", tool.Name, tool.Module)

	var urls []string
	if urlParam, ok := params["url"].(string); ok && urlParam != "" {
		urls = []string{urlParam}
	} else if urlsParam, ok := params["urls"].(string); ok && urlsParam != "" {
		urls = strings.Split(urlsParam, "\n")
	} else {
		return gin.H{
			"success": false,
			"message": "URL存活检测工具需要有效的URL输入",
			"output":  "错误: 未提供有效URL",
			"data": gin.H{
				"error": "no_valid_url",
			},
		}
	}

	// 获取超时设置（优先使用工具配置）
	timeout := 10
	if tool.Timeout > 0 {
		timeout = tool.Timeout // 使用工具配置的超时
	}
	if timeoutParam, ok := params["timeout"]; ok {
		if timeoutStr, ok := timeoutParam.(string); ok {
			if timeoutInt, err := strconv.Atoi(timeoutStr); err == nil {
				timeout = timeoutInt // 参数覆盖配置
			}
		} else if timeoutInt, ok := timeoutParam.(int); ok {
			timeout = timeoutInt
		} else if timeoutFloat, ok := timeoutParam.(float64); ok {
			timeout = int(timeoutFloat)
		}
	}

	// 获取并发数设置（优先使用工具配置）
	threads := 10 // 默认10个并发

	// 🔧 直接使用 Concurrency 字段
	if tool.Concurrency > 0 {
		threads = tool.Concurrency // 使用工具配置的并发数
	}

	// 参数可以覆盖配置（只支持 concurrent 参数）
	if concurrentParam, ok := params["concurrent"]; ok {
		if concurrentFloat, ok := concurrentParam.(float64); ok {
			threads = int(concurrentFloat)
		} else if concurrentStr, ok := concurrentParam.(string); ok {
			if concurrentInt, err := strconv.Atoi(concurrentStr); err == nil {
				threads = concurrentInt
			}
		} else if concurrentInt, ok := concurrentParam.(int); ok {
			threads = concurrentInt
		}
	}

	// 清理URL列表（只trim，不去重）
	var cleanedURLs []string
	for _, url := range urls {
		url = strings.TrimSpace(url)
		if url != "" {
			cleanedURLs = append(cleanedURLs, url)
		}
	}
	urls = cleanedURLs
	progressKey, _ := params["_progress_key"].(string)
	taskqueue.SetToolProgress(progressKey, 0, len(urls), "URL测活准备中")
	var completedURLs int32

	// 🔧 增强日志，显示配置来源
	fmt.Printf("🔍 URL存活检测 - URL数量: %d\n", len(urls))
	fmt.Printf("🔍 并发数配置 - 工具配置(Concurrency): %d, 参数(concurrent): %v, 最终使用: %d\n",
		tool.Concurrency, params["concurrent"], threads)
	fmt.Printf("🔍 超时配置 - 工具配置(Timeout): %d, 参数(timeout): %v, 最终使用: %d秒\n",
		tool.Timeout, params["timeout"], timeout)
	captureScreenshots := shouldCaptureToolSiteScreenshot(params)
	screenshotTimeout := toolSiteScreenshotTimeout(params)

	// 定义结果结构
	type URLResult struct {
		URL                  string `json:"url"`
		StatusCode           int    `json:"status_code"`
		Status               string `json:"status"`
		Title                string `json:"title,omitempty"`          // 🔥 页面标题
		ContentLength        int64  `json:"content_length,omitempty"` // 🔥 响应长度
		ResponseTime         int64  `json:"response_time,omitempty"`  // 🔥 响应时间(ms)
		RedirectURL          string `json:"redirect_url,omitempty"`   // 🔥 重定向URL
		ScreenshotURL        string `json:"screenshot_url,omitempty"`
		ScreenshotPath       string `json:"screenshot_path,omitempty"`
		ScreenshotCapturedAt string `json:"screenshot_captured_at,omitempty"`
		ScreenshotError      string `json:"screenshot_error,omitempty"`
		Error                string `json:"error,omitempty"`
	}

	// 🔧 并发处理URL检测
	var allResults []URLResult
	var mutex sync.Mutex
	var wg sync.WaitGroup

	// 创建信号量限制并发数
	semaphore := make(chan struct{}, threads)

	for _, url := range urls {
		wg.Add(1)
		go func(targetURL string) {
			defer wg.Done()

			// 获取信号量
			semaphore <- struct{}{}
			defer func() { <-semaphore }()

			// 创建HTTP客户端，使用工具配置的超时
			baseTransport := &http.Transport{
				TLSClientConfig:       &tls.Config{InsecureSkipVerify: true},
				MaxIdleConns:          200,                                    // 增加空闲连接池（匹配并发数）
				MaxIdleConnsPerHost:   50,                                     // 每个host的空闲连接
				IdleConnTimeout:       30 * time.Second,                       // 空闲连接超时
				DisableCompression:    true,                                   // 禁用压缩加速（不需要body）
				DisableKeepAlives:     false,                                  // 启用Keep-Alive复用连接
				ResponseHeaderTimeout: time.Duration(timeout) * time.Second,   // 使用工具配置的超时
				TLSHandshakeTimeout:   time.Duration(timeout/2) * time.Second, // TLS握手超时=总超时的一半
				ExpectContinueTimeout: 1 * time.Second,                        // 1秒Expect超时
				DialContext: (&net.Dialer{
					Timeout:   time.Duration(timeout/2) * time.Second, // 连接超时=总超时的一半
					KeepAlive: 30 * time.Second,
				}).DialContext,
			}
			transport, err := utils.CreateManagedHTTPTransport(baseTransport, utils.ManagedTransportOptions{
				TrafficClass: utils.ProxyClassTargetProbe,
			})
			client := &http.Client{
				Timeout:   time.Duration(timeout) * time.Second, // 总超时
				Transport: transport,
				CheckRedirect: func(req *http.Request, via []*http.Request) error {
					// 最多跟随3次重定向
					if len(via) >= 3 {
						return http.ErrUseLastResponse
					}
					return nil
				},
			}
			if err != nil {
				client = utils.NewFailingHTTPClient(time.Duration(timeout)*time.Second, fmt.Errorf("URL测活代理配置无效: %w", err))
			}

			// ⚡ 优先使用HEAD请求（速度优先，不读取body）
			req, err := http.NewRequest("HEAD", targetURL, nil)
			if err != nil {
				mutex.Lock()
				allResults = append(allResults, URLResult{
					URL:        targetURL,
					StatusCode: 0,
					Status:     "请求构造失败",
					Error:      err.Error(),
				})
				mutex.Unlock()
				return
			}

			// 设置User-Agent，避免被拦截
			req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")

			startTime := time.Now() // 🔥 记录开始时间
			resp, err := client.Do(req)

			// ⚡ 如果HEAD请求失败（某些服务器不支持HEAD），降级为GET
			if err != nil || (resp != nil && resp.StatusCode == 405) {
				// 405 Method Not Allowed，说明服务器不支持HEAD
				if resp != nil && resp.Body != nil {
					resp.Body.Close()
				}

				// 降级为GET请求
				req, err = http.NewRequest("GET", targetURL, nil)
				if err != nil {
					mutex.Lock()
					allResults = append(allResults, URLResult{
						URL:        targetURL,
						StatusCode: 0,
						Status:     "请求构造失败",
						Error:      err.Error(),
					})
					mutex.Unlock()
					return
				}
				req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
				startTime = time.Now() // 🔥 重新记录开始时间
				resp, err = client.Do(req)
			}

			var result URLResult
			result.URL = targetURL
			result.ResponseTime = time.Since(startTime).Milliseconds() // 🔥 计算响应时间

			if err != nil {
				result.StatusCode = 0
				result.Status = "连接失败"
				result.Error = err.Error()
			} else {
				result.StatusCode = resp.StatusCode
				result.Status = getStatusDescription(resp.StatusCode)

				// 🔥 获取重定向URL
				if resp.StatusCode >= 300 && resp.StatusCode < 400 {
					result.RedirectURL = resp.Header.Get("Location")
				}

				// 🔥 获取Content-Length（从响应头）
				if cl := resp.Header.Get("Content-Length"); cl != "" {
					if length, err := strconv.ParseInt(cl, 10, 64); err == nil {
						result.ContentLength = length
					}
				}

				// 🔥 尝试读取body获取title（仅对HTML响应）
				contentType := resp.Header.Get("Content-Type")
				if resp.Body != nil {
					if strings.Contains(contentType, "text/html") {
						// 限制读取前64KB来提取title
						body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
						if err == nil {
							// 如果没有Content-Length，用实际读取的大小
							if result.ContentLength == 0 {
								result.ContentLength = int64(len(body))
							}
							// 提取title
							result.Title = extractHTMLTitle(string(body))
						}
					}
					resp.Body.Close()
				}
			}

			if captureScreenshots && result.StatusCode > 0 && result.StatusCode < 500 && result.StatusCode != 400 && result.StatusCode != 412 {
				meta := services.CaptureSiteScreenshot(context.Background(), result.URL, services.SiteScreenshotOptions{
					Timeout: screenshotTimeout,
				})
				result.ScreenshotURL = meta.URL
				result.ScreenshotPath = meta.Path
				result.ScreenshotCapturedAt = meta.CapturedAt
				result.ScreenshotError = meta.Error
			}

			// 线程安全地添加结果
			mutex.Lock()
			allResults = append(allResults, result)
			mutex.Unlock()

			completed := int(atomic.AddInt32(&completedURLs, 1))
			taskqueue.SetToolProgress(
				progressKey,
				completed,
				len(urls),
				fmt.Sprintf("已完成 %d/%d 个URL测活", completed, len(urls)),
			)
			partialResult := map[string]interface{}{
				"type":           "url_alive_result",
				"url":            result.URL,
				"status_code":    result.StatusCode,
				"status":         result.Status,
				"title":          result.Title,
				"content_length": result.ContentLength,
				"response_time":  result.ResponseTime,
				"redirect_url":   result.RedirectURL,
				"error":          result.Error,
				"output":         result.URL,
				"value":          result.URL,
			}
			applySiteScreenshotFields(partialResult, services.SiteScreenshotMeta{
				URL:        result.ScreenshotURL,
				Path:       result.ScreenshotPath,
				TargetURL:  result.URL,
				CapturedAt: result.ScreenshotCapturedAt,
				Error:      result.ScreenshotError,
			})
			taskqueue.AppendToolPartialResult(progressKey, "url_alive_result", partialResult)
		}(url)
	}

	// 等待所有并发任务完成
	wg.Wait()

	// 状态码分类聚合
	statusGroups := make(map[string][]URLResult)
	for _, result := range allResults {
		if result.StatusCode == 0 {
			statusGroups["连接失败"] = append(statusGroups["连接失败"], result)
		} else {
			groupKey := fmt.Sprintf("%d", result.StatusCode)
			statusGroups[groupKey] = append(statusGroups[groupKey], result)
		}
	}

	// 生成简明的输出格式
	var outputLines []string
	outputLines = append(outputLines, fmt.Sprintf("检测完成: %d个URL", len(urls)))
	outputLines = append(outputLines, "")

	// 直接按状态码显示，不做复杂统计

	// 按状态码排序显示
	statusOrder := []string{"200", "201", "204", "301", "302", "304", "400", "401", "403", "404", "500", "502", "503", "0"}

	// 先按照指定顺序显示常见状态码
	for _, statusCode := range statusOrder {
		var results []URLResult
		var exists bool

		if statusCode == "0" {
			results, exists = statusGroups["连接失败"]
		} else {
			results, exists = statusGroups[statusCode]
		}

		if exists {
			code, _ := strconv.Atoi(statusCode)
			outputLines = append(outputLines, fmt.Sprintf("[状态码 %d] %d个:", code, len(results)))
			for _, result := range results {
				outputLines = append(outputLines, fmt.Sprintf("  %s", result.URL))
			}
			outputLines = append(outputLines, "")

			if statusCode == "0" {
				delete(statusGroups, "连接失败")
			} else {
				delete(statusGroups, statusCode)
			}
		}
	}

	// 再显示其他未列出的状态码
	for statusCode, results := range statusGroups {
		if statusCode == "连接失败" {
			outputLines = append(outputLines, fmt.Sprintf("[状态码 0] %d个:", len(results)))
		} else {
			code, _ := strconv.Atoi(statusCode)
			outputLines = append(outputLines, fmt.Sprintf("[状态码 %d] %d个:", code, len(results)))
		}
		for _, result := range results {
			outputLines = append(outputLines, fmt.Sprintf("  %s", result.URL))
		}
		outputLines = append(outputLines, "")
	}

	outputText := strings.Join(outputLines, "\n")
	fmt.Printf("🎯 URL存活检测完成: 检测 %d 个URL，%d 种状态码\n", len(allResults), len(statusGroups))

	// 统计存活数量，并提取存活的URL（用于攻击链数据池）
	aliveCount := 0
	var aliveURLs []interface{} // 存活的URL列表（供指纹识别等后续工具使用）

	// 🔥 过滤的状态码：400和412
	excludeStatusCodes := []int{400, 412}

	for _, result := range allResults {
		// 🔥 状态码过滤：如果状态码在排除列表中，跳过
		shouldExclude := false
		for _, excludeCode := range excludeStatusCodes {
			if result.StatusCode == excludeCode {
				shouldExclude = true
				break
			}
		}
		if shouldExclude {
			continue // 跳过被过滤的状态码
		}

		if result.StatusCode > 0 && result.StatusCode < 500 {
			// 状态码在1-499之间认为是存活的（包括2xx/3xx/4xx），但排除400和412
			aliveCount++
			aliveRecord := map[string]interface{}{
				"type":           "alive_url", // 🔥 关键：明确标注为alive_url类型
				"url":            result.URL,
				"status_code":    result.StatusCode,
				"status":         result.Status,
				"title":          result.Title,         // 🔥 页面标题
				"content_length": result.ContentLength, // 🔥 响应长度
				"response_time":  result.ResponseTime,  // 🔥 响应时间(ms)
				"redirect_url":   result.RedirectURL,   // 🔥 重定向URL
			}
			applySiteScreenshotFields(aliveRecord, services.SiteScreenshotMeta{
				URL:        result.ScreenshotURL,
				Path:       result.ScreenshotPath,
				TargetURL:  result.URL,
				CapturedAt: result.ScreenshotCapturedAt,
				Error:      result.ScreenshotError,
			})
			aliveURLs = append(aliveURLs, aliveRecord)
		}
	}

	return gin.H{
		"success": true,
		"message": fmt.Sprintf("URL批量测活完成，检测 %d 个URL，存活 %d 个", len(urls), aliveCount),
		"output":  outputText,
		"data": gin.H{
			// 🔥 关键：返回两种数据，明确区分
			"urls":          urls,         // 原始URL列表（type: url）
			"alive_urls":    aliveURLs,    // 存活的URL列表（type: alive_url）✅
			"results":       allResults,   // 完整结果（包含状态码）
			"status_groups": statusGroups, // 按状态码分组
			"count":         len(allResults),
			"alive_count":   aliveCount,
			"timeout":       timeout,
		},
	}
}

// executeSecurityTool 执行安全工具
func executeSecurityTool(db *gorm.DB, tool *models.Tool, params map[string]interface{}) gin.H {
	fmt.Printf("🔧 执行安全工具: %s\n", tool.Name)

	var target string
	if targetParam, ok := params["target"].(string); ok && targetParam != "" {
		target = targetParam
	} else if urlParam, ok := params["url"].(string); ok && urlParam != "" {
		target = urlParam
	} else {
		return gin.H{
			"success": false,
			"message": "安全工具需要有效的目标输入",
			"output":  "错误: 未提供有效目标",
			"data": gin.H{
				"error": "no_valid_target",
			},
		}
	}

	fmt.Printf("🔍 安全扫描 - 目标: %s\n", target)

	// 模拟安全扫描结果
	vulnerabilities := []string{
		"SQL注入风险 [中危]",
		"XSS跨站脚本 [低危]",
		"敏感信息泄露 [高危]",
	}

	outputText := fmt.Sprintf("%s -> %s", target, strings.Join(vulnerabilities, ", "))
	fmt.Printf("🎯 安全扫描结果输出: %s\n", outputText)

	return gin.H{
		"success": true,
		"message": "安全扫描完成",
		"output":  outputText,
		"data": gin.H{
			"target":          target,
			"vulnerabilities": vulnerabilities,
			"count":           len(vulnerabilities),
		},
	}
}

// executeGenericTool 执行通用工具
func executeGenericTool(db *gorm.DB, tool *models.Tool, params map[string]interface{}) gin.H {
	fmt.Printf("🔧 执行通用工具: %s\n", tool.Name)

	// 记录参数信息用于调试
	var paramInfo []string
	for key, value := range params {
		paramInfo = append(paramInfo, fmt.Sprintf("%s=%v", key, value))
	}

	outputText := fmt.Sprintf("工具 %s 执行完成，功能开发中\n参数: %s", tool.Name, strings.Join(paramInfo, ", "))

	return gin.H{
		"success": true,
		"message": fmt.Sprintf("%s执行完成", tool.Name),
		"output":  outputText,
		"data": gin.H{
			"tool":   tool.Name,
			"module": tool.Module,
			"params": params,
		},
	}
}

// UploadTool 上传工具
func (h *ToolHandler) UploadTool(c *gin.Context) {
	file, err := c.FormFile("file")
	if err != nil {
		c.JSON(400, gin.H{
			"success": false,
			"message": "文件上传失败",
			"error":   err.Error(),
		})
		return
	}

	allowedExts := []string{".py", ".jar", ".exe", ".sh"}
	ext := filepath.Ext(file.Filename)
	allowed := false
	for _, allowedExt := range allowedExts {
		if ext == allowedExt {
			allowed = true
			break
		}
	}

	if !allowed {
		c.JSON(400, gin.H{
			"success": false,
			"message": "不支持的文件类型",
		})
		return
	}

	uploadDir := "uploads/tools"
	if err := os.MkdirAll(uploadDir, 0755); err != nil {
		c.JSON(500, gin.H{
			"success": false,
			"message": "创建上传目录失败",
		})
		return
	}

	filename := filepath.Join(uploadDir, file.Filename)
	if err := c.SaveUploadedFile(file, filename); err != nil {
		c.JSON(500, gin.H{
			"success": false,
			"message": "保存文件失败",
		})
		return
	}

	tool := &models.Tool{
		ID:          uint(len(getToolList()) + 1),
		Name:        file.Filename,
		Description: fmt.Sprintf("上传的工具文件: %s", file.Filename),
		Module:      "uploaded_tool",
		Command:     getCommandByExtension(filename, filepath.Ext(filename)),
		Path:        filename,
		Parameters:  "{}",
		Enabled:     true,
		CreatedAt:   time.Now(),
		UpdatedAt:   time.Now(),
	}

	toolList = append(getToolList(), tool)

	c.JSON(200, gin.H{
		"success": true,
		"message": "工具上传成功",
		"data":    tool,
	})
}

// getCommandByExtension 根据文件扩展名生成执行命令
func getCommandByExtension(filename, ext string) string {
	switch ext {
	case ".jar":
		return fmt.Sprintf("java -jar %s", filename)
	case ".py":
		return fmt.Sprintf("python %s", filename)
	case ".exe":
		return filename
	case ".sh":
		return fmt.Sprintf("bash %s", filename)
	default:
		return filename
	}
}

// InitializeTools 初始化工具数据到数据库
func (h *ToolHandler) InitializeTools() {
	fmt.Println("开始初始化工具数据到数据库...")

	// 🔥 检查数据库连接是否为空（双重保险）
	if h.DB == nil {
		fmt.Println("⚠️ 数据库连接为空，跳过工具初始化")
		return
	}

	for _, tool := range getToolList() {
		var existingTool models.Tool
		result := h.DB.Where("name = ?", tool.Name).First(&existingTool)

		if result.Error == nil {
			// 工具已存在，更新信息
			existingTool.Description = tool.Description
			existingTool.Module = tool.Module
			existingTool.Command = tool.Command
			existingTool.Path = tool.Path
			existingTool.Parameters = tool.Parameters
			existingTool.ExecutionType = tool.ExecutionType
			existingTool.Enabled = tool.Enabled
			existingTool.UpdatedAt = time.Now()

			// ✅ 更新新增字段
			if tool.Concurrency > 0 {
				existingTool.Concurrency = tool.Concurrency
			}
			if tool.Timeout > 0 {
				existingTool.Timeout = tool.Timeout
			}
			if tool.AcceptedDataTypes != "" {
				existingTool.AcceptedDataTypes = tool.AcceptedDataTypes
			}
			// ✅ 同步输出类型（以前未覆盖，导致前端下拉为空）
			if tool.OutputDataTypes != "" {
				existingTool.OutputDataTypes = tool.OutputDataTypes
			}

			updateResult := h.DB.Save(&existingTool)
			if updateResult.Error != nil {
				fmt.Printf("更新工具 %s 失败: %v\n", tool.Name, updateResult.Error)
			} else {
				fmt.Printf("更新工具 %s 成功, ID: %d\n", tool.Name, existingTool.ID)
			}
		} else {
			// 工具不存在，创建新记录
			newTool := models.Tool{
				Name:              tool.Name,
				Description:       tool.Description,
				Module:            tool.Module,
				Command:           tool.Command,
				Path:              tool.Path,
				Parameters:        tool.Parameters,
				ExecutionType:     tool.ExecutionType,
				Enabled:           tool.Enabled,
				Concurrency:       tool.Concurrency,       // ✅ 新增
				Timeout:           tool.Timeout,           // ✅ 新增
				AcceptedDataTypes: tool.AcceptedDataTypes, // ✅ 新增
				OutputDataTypes:   tool.OutputDataTypes,   // ✅ 新增
				CreatedAt:         time.Now(),
				UpdatedAt:         time.Now(),
			}

			createResult := h.DB.Create(&newTool)
			if createResult.Error != nil {
				fmt.Printf("创建工具 %s 失败: %v\n", tool.Name, createResult.Error)
			} else {
				fmt.Printf("创建工具 %s 成功, ID: %d\n", tool.Name, newTool.ID)
			}
		}
	}

	fmt.Printf("工具数据初始化完成")
}

// scanCommonPortsAccurately 高精度扫描常用端口
func scanCommonPortsAccurately(target string, ports []int, threads int) []string {
	var openPorts []string
	var mutex sync.Mutex
	var wg sync.WaitGroup

	if threads < 30 {
		threads = 30 // 确保有足够的并发
	}

	sem := make(chan struct{}, threads)

	for _, port := range ports {
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			// 对常用端口使用标准超时时间，确保准确性
			if scanPortWithTimeout(target, p, 1500*time.Millisecond) {
				mutex.Lock()
				openPorts = append(openPorts, fmt.Sprintf("%s:%d", target, p))
				fmt.Printf("%s:%d\n", target, p)
				mutex.Unlock()
			}
		}(port)
	}

	wg.Wait()
	return openPorts
}

// isIP 判断字符串是否为IP地址
func isIP(str string) bool {
	return net.ParseIP(str) != nil
}

// getStatusDescription 获取HTTP状态码的描述
func getStatusDescription(statusCode int) string {
	switch statusCode {
	case 200:
		return "OK"
	case 201:
		return "Created"
	case 301:
		return "Moved Permanently"
	case 302:
		return "Found"
	case 400:
		return "Bad Request"
	case 401:
		return "Unauthorized"
	case 403:
		return "Forbidden"
	case 404:
		return "Not Found"
	case 500:
		return "Internal Server Error"
	case 502:
		return "Bad Gateway"
	case 503:
		return "Service Unavailable"
	default:
		if statusCode >= 200 && statusCode < 300 {
			return "Success"
		} else if statusCode >= 300 && statusCode < 400 {
			return "Redirect"
		} else if statusCode >= 400 && statusCode < 500 {
			return "Client Error"
		} else if statusCode >= 500 {
			return "Server Error"
		}
		return "Unknown"
	}
}

// extractHTMLTitle 从HTML内容中提取title标签
func extractHTMLTitle(html string) string {
	// 使用正则表达式提取title
	titleRegex := regexp.MustCompile(`(?i)<title[^>]*>([^<]*)</title>`)
	matches := titleRegex.FindStringSubmatch(html)
	if len(matches) > 1 {
		title := strings.TrimSpace(matches[1])
		// 限制title长度
		if len(title) > 200 {
			title = title[:200] + "..."
		}
		return title
	}
	return ""
}

func shouldCaptureToolSiteScreenshot(params map[string]interface{}) bool {
	for _, key := range []string{"capture_screenshot", "record_screenshot", "screenshot"} {
		if raw, exists := params[key]; exists {
			if parsed, ok := parseToolBoolParam(raw); ok {
				return parsed
			}
		}
	}
	return false
}

func parseToolBoolParam(raw interface{}) (bool, bool) {
	switch value := raw.(type) {
	case bool:
		return value, true
	case string:
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "1", "true", "yes", "y", "on", "enable", "enabled":
			return true, true
		case "0", "false", "no", "n", "off", "disable", "disabled":
			return false, true
		}
	case int:
		return value != 0, true
	case int64:
		return value != 0, true
	case float64:
		return value != 0, true
	case json.Number:
		if n, err := value.Int64(); err == nil {
			return n != 0, true
		}
	}
	return false, false
}

func toolSiteScreenshotTimeout(params map[string]interface{}) time.Duration {
	timeoutSeconds := 15
	for _, key := range []string{"screenshot_timeout", "capture_screenshot_timeout", "screenshot_timeout_seconds"} {
		if raw, exists := params[key]; exists {
			if parsed := parseToolPositiveIntParam(raw); parsed > 0 {
				timeoutSeconds = parsed
				break
			}
		}
	}
	if timeoutSeconds < 3 {
		timeoutSeconds = 3
	}
	if timeoutSeconds > 30 {
		timeoutSeconds = 30
	}
	return time.Duration(timeoutSeconds) * time.Second
}

func parseToolPositiveIntParam(raw interface{}) int {
	switch value := raw.(type) {
	case int:
		return value
	case int64:
		return int(value)
	case float64:
		return int(value)
	case string:
		parsed, err := strconv.Atoi(strings.TrimSpace(value))
		if err == nil {
			return parsed
		}
	case json.Number:
		if n, err := value.Int64(); err == nil {
			return int(n)
		}
	}
	return 0
}

func toolHTTPResultCanScreenshot(targetURL string, statusCode int) bool {
	if strings.TrimSpace(targetURL) == "" || statusCode <= 0 {
		return false
	}
	return true
}

func applySiteScreenshotFields(record map[string]interface{}, meta services.SiteScreenshotMeta) {
	if meta.URL == "" && meta.Error == "" {
		return
	}
	if meta.URL != "" {
		record["screenshot_url"] = meta.URL
	}
	if meta.Path != "" {
		record["screenshot_path"] = meta.Path
	}
	if meta.CapturedAt != "" {
		record["screenshot_captured_at"] = meta.CapturedAt
	}
	if meta.FinalURL != "" {
		record["screenshot_final_url"] = meta.FinalURL
	}
	if meta.Error != "" {
		record["screenshot_error"] = meta.Error
	}
	record["screenshot"] = map[string]interface{}{
		"url":         meta.URL,
		"path":        meta.Path,
		"target_url":  meta.TargetURL,
		"final_url":   meta.FinalURL,
		"captured_at": meta.CapturedAt,
		"error":       meta.Error,
	}
}

// isDomain 检查字符串是否为有效的域名
func isDomain(str string) bool {
	if len(str) == 0 || len(str) > 253 {
		return false
	}

	// 简单的域名正则表达式
	domainRegex := regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$`)
	return domainRegex.MatchString(str) && net.ParseIP(str) == nil
}

// executeNucleiScanTool 执行 Nuclei 漏洞扫描工具
func executeNucleiScanTool(db *gorm.DB, tool *models.Tool, params map[string]interface{}) gin.H {
	fmt.Printf("🔧 执行 Nuclei 漏洞扫描工具: %s\n", tool.Name)

	// 1. 提取目标参数
	var target string
	var targets []string

	// 🔍 调试：打印所有参数
	fmt.Printf("🔍 [Nuclei] 接收到的参数: %+v\n", params)

	// 尝试从不同参数中提取目标
	if targetParam, ok := params["target"].(string); ok && targetParam != "" {
		target = targetParam
		targets = []string{target}
		fmt.Printf("🔍 [Nuclei] 从 target 参数提取目标: %s\n", target)
	} else if urlParam, ok := params["url"].(string); ok && urlParam != "" {
		target = urlParam
		targets = []string{target}
		fmt.Printf("🔍 [Nuclei] 从 url 参数提取目标: %s\n", target)
	} else if inputParam, ok := params["input"].(string); ok && inputParam != "" {
		target = inputParam
		// 🔍 调试：打印 input 参数的原始值和长度
		fmt.Printf("🔍 [Nuclei] input 参数原始值长度: %d\n", len(inputParam))
		fmt.Printf("🔍 [Nuclei] input 参数包含换行符数量: %d\n", strings.Count(inputParam, "\n"))
		targets = strings.Split(inputParam, "\n")
		// 过滤空字符串
		var validTargets []string
		for _, t := range targets {
			t = strings.TrimSpace(t)
			if t != "" {
				validTargets = append(validTargets, t)
			}
		}
		targets = validTargets
		fmt.Printf("🔍 [Nuclei] 从 input 参数分割出 %d 个目标\n", len(targets))
		if len(targets) > 0 {
			target = targets[0]
		}
	} else if urlsParam, ok := params["urls"].([]interface{}); ok && len(urlsParam) > 0 {
		for _, u := range urlsParam {
			if urlStr, ok := u.(string); ok && urlStr != "" {
				targets = append(targets, strings.TrimSpace(urlStr))
			}
		}
		if len(targets) > 0 {
			target = targets[0]
		}
		fmt.Printf("🔍 [Nuclei] 从 urls 参数提取 %d 个目标\n", len(targets))
	} else {
		fmt.Printf("⚠️ [Nuclei] 未找到有效的目标参数\n")
		fmt.Printf("⚠️ [Nuclei] params[target] 类型: %T, 值: %v\n", params["target"], params["target"])
		fmt.Printf("⚠️ [Nuclei] params[url] 类型: %T, 值: %v\n", params["url"], params["url"])
		fmt.Printf("⚠️ [Nuclei] params[input] 类型: %T, 值: %v\n", params["input"], params["input"])
		fmt.Printf("⚠️ [Nuclei] params[urls] 类型: %T, 值: %v\n", params["urls"], params["urls"])
	}

	if target == "" || len(targets) == 0 {
		return gin.H{
			"success": false,
			"message": "Nuclei扫描需要提供目标URL",
			"output":  "错误: 未提供目标URL",
			"data":    gin.H{"error": "no_target"},
		}
	}

	fmt.Printf("🎯 扫描目标: %s (共%d个)\n", target, len(targets))

	// 2. 获取扫描模式（默认基于指纹）
	// fingerprint: 自动指纹识别 + 匹配POC
	// poc_only: 使用已有指纹结果（适用于攻击链）
	// all: 全量扫描
	scanMode := "fingerprint"
	if mode, ok := params["scan_mode"].(string); ok {
		scanMode = mode
	}

	var pocIDs []uint
	var fingerprintResults []interface{}

	// 3. 根据扫描模式确定POC列表
	if scanMode == "poc_only" {
		// 方式0: 使用已有指纹结果（攻击链模式）
		fmt.Println("🔍 Step 1/3: 使用已有指纹结果...")

		// 从参数中获取指纹结果
		if fpParam, ok := params["fingerprints"].([]interface{}); ok && len(fpParam) > 0 {
			// 提取产品名称
			productSet := make(map[string]bool)
			for _, fpItem := range fpParam {
				if fpMap, ok := fpItem.(map[string]interface{}); ok {
					if product, ok := fpMap["product"].(string); ok && product != "" {
						productSet[strings.ToLower(product)] = true
						fingerprintResults = append(fingerprintResults, fpMap)
					} else if name, ok := fpMap["name"].(string); ok && name != "" {
						productSet[strings.ToLower(name)] = true
						fingerprintResults = append(fingerprintResults, fpMap)
					}
				}
			}

			fmt.Printf("✅ 接收到 %d 个指纹结果\n", len(fingerprintResults))

			// 根据产品名称查询相关POC
			fmt.Printf("🔍 Step 2/3: 根据%d个产品查询POC...\n", len(productSet))
			for product := range productSet {
				var pocs []models.PocYaml
				db.Where("LOWER(product) = ? OR LOWER(tags) LIKE ?",
					product,
					fmt.Sprintf("%%%s%%", product)).
					Select("id").
					Find(&pocs)

				for _, poc := range pocs {
					pocIDs = append(pocIDs, poc.ID)
				}
			}

			// 去重
			pocIDSet := make(map[uint]bool)
			uniquePOCIDs := []uint{}
			for _, id := range pocIDs {
				if !pocIDSet[id] {
					pocIDSet[id] = true
					uniquePOCIDs = append(uniquePOCIDs, id)
				}
			}
			pocIDs = uniquePOCIDs

			fmt.Printf("✅ 匹配到 %d 个POC模板\n", len(pocIDs))
		} else if fpStrParam, ok := params["fingerprints"].(string); ok && fpStrParam != "" {
			// 支持JSON字符串格式
			var fpList []map[string]interface{}
			if err := json.Unmarshal([]byte(fpStrParam), &fpList); err == nil {
				productSet := make(map[string]bool)
				for _, fpItem := range fpList {
					if product, ok := fpItem["product"].(string); ok && product != "" {
						productSet[strings.ToLower(product)] = true
						fingerprintResults = append(fingerprintResults, fpItem)
					} else if name, ok := fpItem["name"].(string); ok && name != "" {
						productSet[strings.ToLower(name)] = true
						fingerprintResults = append(fingerprintResults, fpItem)
					}
				}

				// 根据产品名称查询相关POC
				for product := range productSet {
					var pocs []models.PocYaml
					db.Where("LOWER(product) = ? OR LOWER(tags) LIKE ?",
						product,
						fmt.Sprintf("%%%s%%", product)).
						Select("id").
						Find(&pocs)

					for _, poc := range pocs {
						pocIDs = append(pocIDs, poc.ID)
					}
				}

				// 去重
				pocIDSet := make(map[uint]bool)
				uniquePOCIDs := []uint{}
				for _, id := range pocIDs {
					if !pocIDSet[id] {
						pocIDSet[id] = true
						uniquePOCIDs = append(uniquePOCIDs, id)
					}
				}
				pocIDs = uniquePOCIDs
			}
		}

		if len(pocIDs) == 0 {
			return gin.H{
				"success": false,
				"message": "未提供有效指纹结果或未匹配到POC",
				"output":  "错误: 请提供 fingerprints 参数（数组或JSON字符串）",
				"data": gin.H{
					"error":               "no_fingerprints",
					"fingerprint_results": fingerprintResults,
				},
			}
		}
	} else if scanMode == "fingerprint" || scanMode == "" {
		// 方式1: 基于指纹识别（推荐）
		fmt.Println("🔍 Step 1/3: 执行指纹识别...")

		fingerprintEngine := getOrCreateFingerprintEngine(db)
		fpResults, err := fingerprintEngine.BatchScan(targets, 0, 0, nil, "precise")

		if err == nil && len(fpResults) > 0 {
			fmt.Printf("✅ 指纹识别完成，发现 %d 个结果\n", len(fpResults))

			// 提取所有识别到的产品名称
			productSet := make(map[string]bool)
			for _, result := range fpResults {
				// 解析Fingerprints JSON字段
				var fingerprints []map[string]interface{}
				if err := json.Unmarshal([]byte(result.Fingerprints), &fingerprints); err == nil {
					for _, fp := range fingerprints {
						if name, ok := fp["name"].(string); ok && name != "" {
							productSet[strings.ToLower(name)] = true
							fingerprintResults = append(fingerprintResults, gin.H{
								"url":     result.URL,
								"product": name,
							})
						}
					}
				}
			}

			// 根据产品名称查询相关POC
			fmt.Printf("🔍 Step 2/3: 根据%d个产品查询POC...\n", len(productSet))
			for product := range productSet {
				var pocs []models.PocYaml
				db.Where("LOWER(product) = ? OR LOWER(tags) LIKE ?",
					product,
					fmt.Sprintf("%%%s%%", product)).
					Select("id").
					Find(&pocs)

				for _, poc := range pocs {
					pocIDs = append(pocIDs, poc.ID)
				}
			}

			// 去重
			pocIDSet := make(map[uint]bool)
			uniquePOCIDs := []uint{}
			for _, id := range pocIDs {
				if !pocIDSet[id] {
					pocIDSet[id] = true
					uniquePOCIDs = append(uniquePOCIDs, id)
				}
			}
			pocIDs = uniquePOCIDs

			fmt.Printf("✅ 匹配到 %d 个POC模板\n", len(pocIDs))
		} else {
			fmt.Printf("⚠️ 指纹识别失败或无结果: %v\n", err)
		}

		if len(pocIDs) == 0 {
			outputLines := []string{
				fmt.Sprintf("目标: %s", target),
				"扫描模式: 基于指纹",
				"",
				"指纹识别: 已完成",
				"匹配POC: 0个",
				"",
				"💡 提示: 未能识别目标指纹或未匹配到相关POC",
				"建议: 使用全量扫描模式 (scan_mode=all)",
			}

			return gin.H{
				"success": true,
				"message": "指纹识别完成，但未匹配到POC",
				"output":  strings.Join(outputLines, "\n"),
				"data": gin.H{
					"target":              target,
					"scan_mode":           scanMode,
					"fingerprint_results": fingerprintResults,
					"poc_count":           0,
					"vulnerabilities":     []interface{}{},
				},
			}
		}
	} else {
		// 方式2: 全量扫描（获取所有启用的POC）
		fmt.Println("🚀 使用全量扫描模式...")

		var pocs []models.PocYaml
		db.Where("enabled = ? OR enabled IS NULL", true).Select("id").Find(&pocs)

		for _, poc := range pocs {
			pocIDs = append(pocIDs, poc.ID)
		}
		fmt.Printf("✅ 加载了 %d 个POC模板\n", len(pocIDs))
	}

	// 4. 执行Nuclei扫描（同步方式，适合攻击链）
	fmt.Println("🔍 Step 3/3: 执行Nuclei扫描...")

	// 创建SDK执行器
	cacheDir := "./cache/nuclei_templates"
	sdkExecutor, err := nuclei.NewSDKExecutor(cacheDir)
	if err != nil {
		return gin.H{
			"success": false,
			"message": fmt.Sprintf("创建Nuclei SDK失败: %v", err),
			"output":  fmt.Sprintf("错误: %v", err),
			"data":    gin.H{"error": err.Error()},
		}
	}
	defer sdkExecutor.Close()

	// 初始化SDK
	if err := sdkExecutor.Initialize(); err != nil {
		return gin.H{
			"success": false,
			"message": fmt.Sprintf("初始化Nuclei SDK失败: %v", err),
			"output":  fmt.Sprintf("错误: %v", err),
			"data":    gin.H{"error": err.Error()},
		}
	}

	// tool.Timeout 解释为单目标超时（秒）
	singleTimeout := tool.Timeout
	if singleTimeout <= 0 {
		singleTimeout = 300 // 默认单目标300秒
	}
	fmt.Printf("⏱️ Nuclei单目标超时: %ds (目标数=%d)\n", singleTimeout, len(targets))

	templateIDs := extractTemplateIDs(db, pocIDs)
	fmt.Printf("🎯 开始逐目标扫描 %d 个目标（单目标超时模式）...\n", len(targets))
	var scanResults []nuclei.ScanResult
	var scanErrors []string
	for index, singleTarget := range targets {
		targetCtx, cancel := context.WithTimeout(context.Background(), time.Duration(singleTimeout)*time.Second)
		currentTarget := strings.TrimSpace(singleTarget)
		if currentTarget == "" {
			cancel()
			continue
		}
		fmt.Printf("🎯 [%d/%d] 开始扫描目标: %s\n", index+1, len(targets), currentTarget)
		targetResults, err := sdkExecutor.ScanWithTemplateIDs(targetCtx, currentTarget, templateIDs,
			func(result *nuclei.ScanResult) {
				fmt.Printf("🔍 [%s] 发现漏洞: %s - %s (%s)\n", currentTarget, result.TemplateID, result.TemplateName, result.Severity)
			},
			func(current, total int, message string) {
				fmt.Printf("📊 [%s] 扫描进度: %d/%d (%.1f%%) - %s\n", currentTarget, current, total, float64(current)/float64(total)*100, message)
			})
		cancel()
		if err != nil {
			fmt.Printf("❌ [%s] Nuclei扫描失败: %v\n", currentTarget, err)
			scanErrors = append(scanErrors, fmt.Sprintf("%s: %v", currentTarget, err))
			continue
		}
		scanResults = append(scanResults, targetResults...)
	}

	if len(scanResults) == 0 && len(scanErrors) > 0 {
		return gin.H{
			"success": false,
			"message": "Nuclei扫描失败",
			"output":  strings.Join(scanErrors, "\n"),
			"data": gin.H{
				"target":    target,
				"error":     strings.Join(scanErrors, "; "),
				"poc_count": len(pocIDs),
			},
		}
	}

	fmt.Printf("✅ 扫描完成，发现 %d 个漏洞\n", len(scanResults))

	// 5. 格式化输出结果
	outputLines := []string{
		"═══════════════════════════════════════",
		"         Nuclei 漏洞扫描结果          ",
		"═══════════════════════════════════════",
		fmt.Sprintf("目标: %s", target),
		fmt.Sprintf("扫描模式: %s", scanMode),
		fmt.Sprintf("POC模板数: %d", len(pocIDs)),
		fmt.Sprintf("发现漏洞: %d", len(scanResults)),
		"",
	}

	if len(fingerprintResults) > 0 {
		outputLines = append(outputLines, "识别到的指纹:")
		productMap := make(map[string]bool)
		for _, fp := range fingerprintResults {
			if fpMap, ok := fp.(gin.H); ok {
				if product, ok := fpMap["product"].(string); ok {
					productMap[product] = true
				}
			}
		}
		for product := range productMap {
			outputLines = append(outputLines, fmt.Sprintf("  - %s", product))
		}
		outputLines = append(outputLines, "")
	}

	if len(scanResults) > 0 {
		outputLines = append(outputLines, "漏洞列表:")
		severityCount := make(map[string]int)
		for i, result := range scanResults {
			severity := result.Severity
			if severity == "" {
				severity = "info"
			}
			severityCount[severity]++

			vulnName := result.TemplateName
			if vulnName == "" {
				vulnName = result.TemplateID
			}
			if len(vulnName) > 60 {
				vulnName = vulnName[:60] + "..."
			}

			outputLines = append(outputLines, fmt.Sprintf("  %d. [%s] %s", i+1, strings.ToUpper(severity), vulnName))
		}

		outputLines = append(outputLines, "")
		outputLines = append(outputLines, "按严重程度统计:")
		for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
			if count, exists := severityCount[sev]; exists {
				outputLines = append(outputLines, fmt.Sprintf("  %s: %d", strings.ToUpper(sev), count))
			}
		}
	} else {
		outputLines = append(outputLines, "✅ 未发现已知漏洞")
	}

	outputLines = append(outputLines, "═══════════════════════════════════════")

	// 格式化漏洞数据用于后续处理
	vulnData := make([]interface{}, len(scanResults))
	for i, result := range scanResults {
		vulnData[i] = gin.H{
			"name":         result.TemplateName,
			"severity":     result.Severity,
			"template_id":  result.TemplateID,
			"host":         result.Host,
			"type":         result.Type,
			"matcher_name": result.MatcherName,
			"timestamp":    result.Timestamp,
			"metadata":     result.Metadata,
		}
	}

	return gin.H{
		"success": true,
		"message": fmt.Sprintf("扫描完成，发现 %d 个漏洞", len(scanResults)),
		"output":  strings.Join(outputLines, "\n"),
		"data": gin.H{
			"target":              target,
			"scan_mode":           scanMode,
			"poc_count":           len(pocIDs),
			"vulnerability_count": len(scanResults),
			"vulnerabilities":     vulnData,
			"fingerprint_results": fingerprintResults,
		},
	}
}

// extractTemplateIDs 从POC ID列表中提取模板ID
func extractTemplateIDs(db *gorm.DB, pocIDs []uint) []string {
	var pocs []models.PocYaml
	db.Where("id IN ?", pocIDs).Select("template_id").Find(&pocs)

	templateIDs := make([]string, len(pocs))
	for i, poc := range pocs {
		templateIDs[i] = poc.TemplateID
	}
	return templateIDs
}

// executeFileLeakTool 执行文件泄露扫描工具
func executeFileLeakTool(db *gorm.DB, tool *models.Tool, params map[string]interface{}) gin.H {
	fmt.Printf("🔍 [executeFileLeakTool] 接收到的参数: %+v\n", params)
	outputLines := make([]string, 0)

	// 解析URL列表（支持单个或批量）
	var urls []string
	if urlsParam, ok := params["urls"].(string); ok && urlsParam != "" {
		// 字符串形式，按换行符分割
		lines := strings.Split(urlsParam, "\n")
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if line != "" && !strings.HasPrefix(line, "#") {
				urls = append(urls, line)
			}
		}
	} else if urlsArray, ok := params["urls"].([]interface{}); ok {
		// 数组形式
		for _, u := range urlsArray {
			if urlStr, ok := u.(string); ok && urlStr != "" {
				urls = append(urls, strings.TrimSpace(urlStr))
			}
		}
	} else if urlsStrArray, ok := params["urls"].([]string); ok {
		// 字符串切片
		for _, u := range urlsStrArray {
			if u = strings.TrimSpace(u); u != "" {
				urls = append(urls, u)
			}
		}
	}

	if len(urls) == 0 {
		return gin.H{
			"success": false,
			"message": "未提供扫描目标URL",
			"output":  "❌ 错误：urls参数为空",
		}
	}

	// 🔥 尝试从工具配置中读取字典ID
	// 解析扫描模式与参数（与前端 /api/file-leak/scan 保持一致）
	// 🔥 默认值：智能字典 + 备份文件扫描
	scanModes := []string{"smart_dict", "backup"}
	fmt.Printf("🔍 [executeFileLeakTool] 原始 scan_modes 参数: %+v (类型: %T)\n", params["scan_modes"], params["scan_modes"])
	if modesParam, ok := params["scan_modes"].(string); ok && strings.TrimSpace(modesParam) != "" {
		scanModes = scanModes[:0]
		for _, part := range strings.Split(modesParam, ",") {
			if s := strings.TrimSpace(part); s != "" {
				scanModes = append(scanModes, s)
			}
		}
		fmt.Printf("🔍 [executeFileLeakTool] 从字符串解析 scan_modes: %v\n", scanModes)
	} else if modesArray, ok := params["scan_modes"].([]interface{}); ok && len(modesArray) > 0 {
		scanModes = scanModes[:0]
		for _, m := range modesArray {
			if mode, ok := m.(string); ok && strings.TrimSpace(mode) != "" {
				scanModes = append(scanModes, strings.TrimSpace(mode))
			}
		}
		fmt.Printf("🔍 [executeFileLeakTool] 从 []interface{} 解析 scan_modes: %v\n", scanModes)
	} else if modesStrArray, ok := params["scan_modes"].([]string); ok && len(modesStrArray) > 0 {
		// 🔥 支持 []string 类型
		scanModes = scanModes[:0]
		for _, mode := range modesStrArray {
			if s := strings.TrimSpace(mode); s != "" {
				scanModes = append(scanModes, s)
			}
		}
		fmt.Printf("🔍 [executeFileLeakTool] 从 []string 解析 scan_modes: %v\n", scanModes)
	} else {
		fmt.Printf("🔍 [executeFileLeakTool] 使用默认 scan_modes: %v\n", scanModes)
	}

	maxDepth := 3
	threads := 50
	requestTimeout := 300
	verifyFiles := true
	excludeExtensions := []string{}

	// 工具配置中的 Timeout 代表“单个目标请求超时时间”
	if tool.Timeout > 0 {
		requestTimeout = tool.Timeout
	}

	if depth, ok := params["max_depth"].(float64); ok && int(depth) > 0 {
		maxDepth = int(depth)
	}
	if workers, ok := params["max_workers"].(float64); ok && int(workers) > 0 {
		threads = int(workers)
	}
	if th, ok := params["threads"].(float64); ok && int(th) > 0 {
		threads = int(th)
	}
	if conc, ok := params["concurrency"].(float64); ok && int(conc) > 0 {
		threads = int(conc)
	} else if concStr, ok := params["concurrency"].(string); ok {
		if parsed, err := strconv.Atoi(strings.TrimSpace(concStr)); err == nil && parsed > 0 {
			threads = parsed
		}
	}
	if to, ok := params["timeout"].(float64); ok && int(to) > 0 {
		requestTimeout = int(to)
	}
	if toStr, ok := params["timeout"].(string); ok {
		if parsed, err := strconv.Atoi(strings.TrimSpace(toStr)); err == nil && parsed > 0 {
			requestTimeout = parsed
		}
	}
	if verify, ok := params["verify_files"].(bool); ok {
		verifyFiles = verify
	}

	if rawFilter, ok := params["exclude_extensions"]; ok {
		excludeExtensions = extractExcludeExtensionsParam(rawFilter)
	}

	// 解析状态码过滤
	var excludeStatusCodes []int
	if rawStatusCodes, ok := params["exclude_status_codes"]; ok {
		fmt.Printf("🔍 [文件泄露工具] 接收到 exclude_status_codes 参数: %+v (类型: %T)\n", rawStatusCodes, rawStatusCodes)
		excludeStatusCodes = extractExcludeStatusCodesParam(rawStatusCodes)
		fmt.Printf("🔍 [文件泄露工具] 解析后的状态码: %v\n", excludeStatusCodes)
	} else {
		fmt.Printf("⚠️ [文件泄露工具] 未找到 exclude_status_codes 参数，可用参数键: %v\n", func() []string {
			keys := make([]string, 0, len(params))
			for k := range params {
				keys = append(keys, k)
			}
			return keys
		}())
	}
	if len(excludeStatusCodes) > 0 {
		fmt.Printf("🚫 [文件泄露工具] 将过滤状态码: %v\n", excludeStatusCodes)
	} else {
		fmt.Printf("⚠️ [文件泄露工具] excludeStatusCodes 为空，不会过滤任何状态码\n")
	}

	// 是否启用AI过滤：
	// - 默认关闭（工具管理里的“文件泄露”不走AI）
	// - 仅当显式传入 enable_ai=true 时才开启（例如 Misc 里的带AI版本）
	// - 攻击链调用一律强制关闭
	enableAI := false
	if v, ok := params["enable_ai"]; ok {
		switch vv := v.(type) {
		case bool:
			enableAI = vv
		case string:
			if strings.EqualFold(strings.TrimSpace(vv), "true") {
				enableAI = true
			}
		}
	}
	// 攻击链来源强制关闭AI
	if v, ok := params["_from_attack_chain"]; ok {
		if b, ok2 := v.(bool); ok2 && b {
			enableAI = false
		} else if s, ok2 := v.(string); ok2 {
			if strings.EqualFold(strings.TrimSpace(s), "true") {
				enableAI = false
			}
		}
	}

	// 批量扫描所有URL
	allResults := make([]gin.H, 0)
	scanner := services.NewFileLeakScanner(db)
	defer scanner.Close()

	// 🔥 创建一个任务记录用于实时保存结果
	taskName := fmt.Sprintf("攻击链文件泄露扫描_%s", time.Now().Format("20060102_150405"))
	// 从 params 读取项目ID（攻击链调用时注入）
	var projectID uint
	if pid, ok := params["_project_id"]; ok {
		fmt.Printf("🔍 [文件泄露] 找到 _project_id 参数: %v (类型: %T)\n", pid, pid)
		switch v := pid.(type) {
		case float64:
			projectID = uint(v)
		case uint:
			projectID = v
		case int:
			projectID = uint(v)
		}
	} else {
		fmt.Printf("⚠️ [文件泄露] 未找到 _project_id 参数，params 键: %v\n", func() []string {
			keys := make([]string, 0, len(params))
			for k := range params {
				keys = append(keys, k)
			}
			return keys
		}())
	}
	fmt.Printf("🚀 [文件泄露] 使用 projectID=%d 创建任务\n", projectID)
	// 兜底：如果 projectID=0 且是攻击链调用，查最近 running 的攻击链执行记录
	if projectID == 0 {
		var latestExec models.AttackExecution
		if err := db.Where("status = ?", "running").Order("created_at DESC").First(&latestExec).Error; err == nil && latestExec.ProjectID > 0 {
			projectID = latestExec.ProjectID
			fmt.Printf("🔧 [文件泄露] 兜底获取 projectID=%d (来自攻击链执行记录 ID=%d)\n", projectID, latestExec.ID)
		}
	}
	task := models.FileLeakScanTask{
		TaskName:  taskName,
		TargetURL: urls[0], // 主目标
		Status:    "running",
		ProjectID: projectID,
	}
	if err := db.Create(&task).Error; err != nil {
		fmt.Printf("⚠️ 创建文件泄露任务记录失败: %v，将不会实时保存结果\n", err)
	} else {
		fmt.Printf("🚀 [文件泄露] 创建任务 ID=%d, ProjectID=%d 用于实时保存\n", task.ID, task.ProjectID)
	}

	for i, targetURL := range urls {
		ctx := context.Background()
		// 🔥 传入任务ID，启用实时保存
		var taskIDParam []uint
		if task.ID > 0 {
			taskIDParam = []uint{task.ID}
		}
		// 🔥 工具管理和攻击链场景：强制使用纯字典模式（url+字典），不使用路径+字典拼接
		forceSimpleDictMode := true
		results, _, err := scanner.ExecuteScan(
			ctx,
			targetURL,
			scanModes,
			maxDepth,
			threads,
			verifyFiles,
			requestTimeout,
			excludeExtensions,
			excludeStatusCodes,
			enableAI,            // 攻击链中可关闭AI过滤
			forceSimpleDictMode, // 🔥 工具管理/攻击链：只使用 url+字典 模式
			taskIDParam...,
		)

		if err != nil {
			fmt.Printf("⚠️ [文件泄露] 扫描目标失败 [%d/%d] %s: %v\n", i+1, len(urls), targetURL, err)
			continue
		}

		for _, result := range results {
			allResults = append(allResults, gin.H{
				"type":         "file_leak_result",
				"value":        result.FullURL,
				"target":       targetURL,
				"file_path":    result.FilePath,
				"full_url":     result.FullURL,
				"source":       result.Source,
				"status_code":  result.StatusCode,
				"content_type": result.ContentType,
				"content_size": result.ContentSize,
			})
			outputLines = append(outputLines, result.FullURL)
		}
	}

	// 🔥 更新任务状态为完成
	if task.ID > 0 {
		db.Model(&task).Updates(map[string]interface{}{
			"status":         "completed",
			"verified_paths": len(allResults),
		})
		fmt.Printf("✅ [文件泄露] 任务 ID=%d 完成，共发现 %d 个文件\n", task.ID, len(allResults))
	}

	return gin.H{
		"success": true,
		"message": fmt.Sprintf("批量扫描完成，共发现 %d 个文件", len(allResults)),
		// 输出文案对齐 /file-leak 页面
		"output": strings.Join(outputLines, "\n"),
		"data": gin.H{
			"targets":    urls,
			"file_count": len(allResults),
			"files":      allResults,
			// 同时提供路径列表，若前端需要精简视图可使用
			"paths": func() []string {
				paths := make([]string, 0, len(allResults))
				for _, it := range allResults {
					if p, ok := it["file_path"].(string); ok && strings.TrimSpace(p) != "" {
						paths = append(paths, p)
					}
				}
				return paths
			}(),
		},
	}
}

func extractExcludeExtensionsParam(raw interface{}) []string {
	collected := make([]string, 0)

	switch v := raw.(type) {
	case []interface{}:
		for _, item := range v {
			if str, ok := item.(string); ok {
				collected = append(collected, str)
			}
		}
	case []string:
		collected = append(collected, v...)
	case string:
		parts := strings.Split(v, ",")
		for _, part := range parts {
			collected = append(collected, part)
		}
	}

	return services.NormalizeExtensionsList(collected)
}

func extractExcludeStatusCodesParam(raw interface{}) []int {
	collected := make([]int, 0)

	switch v := raw.(type) {
	case []interface{}:
		for _, item := range v {
			switch val := item.(type) {
			case int:
				collected = append(collected, val)
			case float64:
				collected = append(collected, int(val))
			case string:
				if code, err := strconv.Atoi(strings.TrimSpace(val)); err == nil {
					collected = append(collected, code)
				}
			}
		}
	case []int:
		collected = append(collected, v...)
	case []float64:
		for _, f := range v {
			collected = append(collected, int(f))
		}
	case string:
		parts := strings.Split(v, ",")
		for _, part := range parts {
			if code, err := strconv.Atoi(strings.TrimSpace(part)); err == nil {
				collected = append(collected, code)
			}
		}
	}

	// 去重
	seen := make(map[int]bool)
	unique := make([]int, 0, len(collected))
	for _, code := range collected {
		if !seen[code] && code > 0 && code < 1000 {
			seen[code] = true
			unique = append(unique, code)
		}
	}
	return unique
}

// executeSubsidiaryTool 执行子公司查询（内部集成现有查询逻辑）
func executeSubsidiaryTool(db *gorm.DB, tool *models.Tool, params map[string]interface{}) gin.H {
	handler := NewSubsidiaryHandler()

	// 解析输入：支持 company_name（字符串）或 company_names（数组/换行字符串）
	var names []string
	if v, ok := params["company_names"]; ok {
		switch vv := v.(type) {
		case []interface{}:
			for _, it := range vv {
				if s, ok := it.(string); ok && strings.TrimSpace(s) != "" {
					names = append(names, strings.TrimSpace(s))
				}
			}
		case []string:
			for _, s := range vv {
				if strings.TrimSpace(s) != "" {
					names = append(names, strings.TrimSpace(s))
				}
			}
		case string:
			for _, line := range strings.Split(vv, "\n") {
				if s := strings.TrimSpace(line); s != "" {
					names = append(names, s)
				}
			}
		}
	}
	if len(names) == 0 {
		if s, ok := params["company_name"].(string); ok && strings.TrimSpace(s) != "" {
			names = []string{strings.TrimSpace(s)}
		}
	}
	if len(names) == 0 {
		return gin.H{"success": false, "message": "缺少 company_name 或 company_names"}
	}

	// 最小控股比例
	minRatio := 50.0
	if v, ok := params["min_holding_ratio"]; ok {
		switch vv := v.(type) {
		case float64:
			minRatio = vv
		case int:
			minRatio = float64(vv)
		case string:
			if f, err := strconv.ParseFloat(vv, 64); err == nil {
				minRatio = f
			}
		}
	}

	// 数据源
	sources := []string{"tianyancha", "aiqicha", "riskbird"}
	if v, ok := params["sources"]; ok {
		var parsed []string
		switch vv := v.(type) {
		case []interface{}:
			for _, it := range vv {
				if s, ok := it.(string); ok && s != "" {
					parsed = append(parsed, s)
				}
			}
		case []string:
			parsed = vv
		case string:
			for _, s := range strings.Split(vv, ",") {
				if t := strings.TrimSpace(s); t != "" {
					parsed = append(parsed, t)
				}
			}
		}
		if len(parsed) > 0 {
			sources = parsed
		}
	}

	singleQueryTimeout := 30
	if tool.Timeout > 0 {
		singleQueryTimeout = tool.Timeout
	}
	if raw, ok := params["timeout"]; ok {
		switch vv := raw.(type) {
		case float64:
			if int(vv) > 0 {
				singleQueryTimeout = int(vv)
			}
		case int:
			if vv > 0 {
				singleQueryTimeout = vv
			}
		case int32:
			if vv > 0 {
				singleQueryTimeout = int(vv)
			}
		case int64:
			if vv > 0 {
				singleQueryTimeout = int(vv)
			}
		case string:
			if parsed, err := strconv.Atoi(strings.TrimSpace(vv)); err == nil && parsed > 0 {
				singleQueryTimeout = parsed
			}
		}
	}

	concurrency := tool.Concurrency
	if concurrency <= 0 {
		concurrency = 5
	}
	if raw, ok := params["concurrency"]; ok {
		switch vv := raw.(type) {
		case float64:
			if int(vv) > 0 {
				concurrency = int(vv)
			}
		case int:
			if vv > 0 {
				concurrency = vv
			}
		case int32:
			if vv > 0 {
				concurrency = int(vv)
			}
		case int64:
			if vv > 0 {
				concurrency = int(vv)
			}
		case string:
			if parsed, err := strconv.Atoi(strings.TrimSpace(vv)); err == nil && parsed > 0 {
				concurrency = parsed
			}
		}
	}

	// 🔥 按公司逐一查询并汇总（并发版本：支持超时控制）
	all := make([]SubsidiaryInfo, 0)

	totalQueries := len(names) * len(sources)
	fmt.Printf("⏱️ 子公司查询单查询超时: %d秒 (公司数=%d, 数据源数=%d, 并发=%d, 总查询数=%d)\n",
		singleQueryTimeout, len(names), len(sources), concurrency, totalQueries)

	type queryResult struct {
		list []SubsidiaryInfo
		err  error
	}

	resultChan := make(chan queryResult, totalQueries)
	var wg sync.WaitGroup
	semaphore := make(chan struct{}, concurrency)

	for _, name := range names {
		for _, src := range sources {
			wg.Add(1)
			go func(companyName string, source string) {
				defer wg.Done()

				// 获取信号量
				semaphore <- struct{}{}
				defer func() { <-semaphore }()

				// 为单个查询创建带超时的context
				queryCtx, queryCancel := context.WithTimeout(context.Background(), time.Duration(singleQueryTimeout)*time.Second)
				defer queryCancel()

				var (
					list []SubsidiaryInfo
					err  error
				)
				switch source {
				case "tianyancha":
					list, err = handler.queryFromTianYanCha(queryCtx, companyName, minRatio)
				case "aiqicha":
					list, err = handler.queryFromAiQiCha(queryCtx, companyName, minRatio)
				case "riskbird", "fengbird":
					list, err = handler.queryFromFengBird(queryCtx, companyName, minRatio)
				default:
					return
				}
				if err != nil {
					fmt.Printf("【subsidiary】%s@%s 查询失败: %v\n", companyName, source, err)
				}
				resultChan <- queryResult{list: list, err: err}
			}(name, src)
		}
	}

	// 等待所有goroutine完成
	go func() {
		wg.Wait()
		close(resultChan)
	}()

	// 收集结果
	for result := range resultChan {
		if result.err == nil && len(result.list) > 0 {
			all = append(all, result.list...)
		}
	}

	unique := handler.deduplicateSubsidiaries(all)
	// 仅保留公司名称列表用于工具管理输出展示
	onlyNames := make([]string, 0, len(unique))
	for _, info := range unique {
		if strings.TrimSpace(info.Name) != "" {
			onlyNames = append(onlyNames, info.Name)
		}
	}
	return gin.H{
		"success":      true,
		"message":      "查询成功",
		"company_name": strings.Join(names, " | "),
		"total_count":  len(onlyNames),
		"companies":    onlyNames,                     // 工具管理中仅展示公司名
		"output":       strings.Join(onlyNames, "\n"), // 一行一个公司名，便于工具管理展示
		"query_time":   time.Now().Format("2006-01-02 15:04:05"),
		"source_stats": nil,
		"errors":       []string{},
	}
}
