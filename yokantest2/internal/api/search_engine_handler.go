package api

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"yokantest2/internal/search_engines"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// SearchEngineHandler 搜索引擎处理器
type SearchEngineHandler struct {
	DB *gorm.DB
}

// NewSearchEngineHandler 创建搜索引擎处理器
func NewSearchEngineHandler(db *gorm.DB) *SearchEngineHandler {
	return &SearchEngineHandler{DB: db}
}

func stripFofaRestrictedFields(fields string) string {
	parts := strings.Split(fields, ",")
	filtered := make([]string, 0, len(parts))
	for _, field := range parts {
		name := strings.TrimSpace(field)
		if name == "" || name == "lastupdatetime" {
			continue
		}
		filtered = append(filtered, name)
	}
	if len(filtered) == 0 {
		return "host,title,ip,port,domain,protocol,server,country,city"
	}
	return strings.Join(filtered, ",")
}

// loadAPIConfig 从配置文件加载API密钥
func (h *SearchEngineHandler) loadAPIConfig(engineName string) map[string]string {
	apiKeys := make(map[string]string)
	configFile := "data/global-config.json"

	data, err := os.ReadFile(configFile)
	if err != nil {
		return apiKeys
	}

	var config map[string]interface{}
	if json.Unmarshal(data, &config) != nil {
		return apiKeys
	}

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

	return apiKeys
}

// SearchFOFA FOFA搜索引擎 - 支持分页查询和全量导出
func (h *SearchEngineHandler) SearchFOFA(c *gin.Context) {
	var req struct {
		Query      string `json:"query" binding:"required"`
		Size       int    `json:"size"`        // 每页数量
		Page       int    `json:"page"`        // 页码
		Full       bool   `json:"full"`        // 是否全量导出
		FullSearch bool   `json:"full_search"` // 是否全量搜索（搜索全部历史数据，而非仅1年内）
		Fields     string `json:"fields"`
		APIKey     string `json:"api_key"`
		Email      string `json:"api_email"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{
			"success": false,
			"message": "参数错误",
			"error":   err.Error(),
		})
		return
	}

	// 获取API密钥
	apiKeys := h.loadAPIConfig("fofa")
	if req.APIKey != "" {
		apiKeys["api_key"] = req.APIKey
	}
	if req.Email != "" {
		apiKeys["api_email"] = req.Email
	}

	// 检查API密钥
	if apiKeys["api_key"] == "" || apiKeys["api_email"] == "" {
		c.JSON(400, gin.H{
			"success": false,
			"message": "FOFA API密钥未配置",
			"error":   "missing_api_key",
		})
		return
	}

	// 设置默认值
	if req.Size == 0 {
		req.Size = 100 // 默认每页100条
	}
	if req.Page == 0 {
		req.Page = 1
	}
	if req.Fields == "" {
		req.Fields = "host,title,ip,port,domain,protocol,server,country,city"
	}

	fmt.Printf("🔍 FOFA搜索 - 查询: %s, 页码: %d, 每页: %d, 全量导出: %v, 全量搜索: %v\n", req.Query, req.Page, req.Size, req.Full, req.FullSearch)

	// 调用FOFA搜索
	fofaResults, total, err := search_engines.FofaSearch(search_engines.FofaParams{
		Query:      req.Query,
		APIKey:     apiKeys["api_key"],
		APIEmail:   apiKeys["api_email"],
		Size:       req.Size,
		Page:       req.Page,
		Fields:     req.Fields,
		Full:       req.Full,
		FullSearch: req.FullSearch,
	})

	if err != nil && strings.Contains(req.Fields, "lastupdatetime") &&
		(strings.Contains(err.Error(), "820001") || strings.Contains(err.Error(), "lastupdatetime")) {
		fallbackFields := stripFofaRestrictedFields(req.Fields)
		fmt.Printf("⚠️ FOFA字段降级重试: %s -> %s\n", req.Fields, fallbackFields)
		req.Fields = fallbackFields
		fofaResults, total, err = search_engines.FofaSearch(search_engines.FofaParams{
			Query:      req.Query,
			APIKey:     apiKeys["api_key"],
			APIEmail:   apiKeys["api_email"],
			Size:       req.Size,
			Page:       req.Page,
			Fields:     req.Fields,
			Full:       req.Full,
			FullSearch: req.FullSearch,
		})
	}

	if err != nil {
		fmt.Printf("❌ FOFA搜索失败: %v\n", err)
		c.JSON(500, gin.H{
			"success": false,
			"message": fmt.Sprintf("FOFA搜索失败: %v", err),
			"error":   err.Error(),
		})
		return
	}

	// 格式化结果
	var structuredResults []map[string]interface{}
	for i, result := range fofaResults {
		cleanHost := result.Host
		if strings.HasPrefix(cleanHost, "https://") {
			cleanHost = strings.TrimPrefix(cleanHost, "https://")
		} else if strings.HasPrefix(cleanHost, "http://") {
			cleanHost = strings.TrimPrefix(cleanHost, "http://")
		}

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
			"id":             fmt.Sprintf("fofa_%d", i+1),
			"engine":         "fofa",
			"host":           cleanHost,
			"title":          result.Title,
			"ip":             result.IP,
			"port":           result.Port,
			"domain":         result.Domain,
			"protocol":       result.Protocol,
			"server":         result.Server,
			"country":        result.Country,
			"city":           result.City,
			"fid":            result.Fid,
			"structinfo":     result.Structinfo,
			"lastupdatetime": result.LastUpdateTime,
			"url":            url,
		}
		structuredResults = append(structuredResults, resultData)
	}

	fmt.Printf("✅ FOFA搜索完成，找到 %d 条结果\n", len(structuredResults))

	c.JSON(200, gin.H{
		"success": true,
		"message": fmt.Sprintf("FOFA搜索完成，找到 %d 条结果", len(fofaResults)),
		"results": structuredResults,
		"total":   total,
		"data": gin.H{
			"results": structuredResults,
			"total":   total,
			"engine":  "fofa",
		},
	})
}

// SearchHunter Hunter搜索引擎
func (h *SearchEngineHandler) SearchHunter(c *gin.Context) {
	var req struct {
		Query    string `json:"query" binding:"required"`
		Page     int    `json:"page"`
		PageSize int    `json:"page_size"`
		APIKey   string `json:"api_key"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{
			"success": false,
			"message": "参数错误",
			"error":   err.Error(),
		})
		return
	}

	// 获取API密钥
	apiKeys := h.loadAPIConfig("hunter")
	if req.APIKey != "" {
		apiKeys["api_key"] = req.APIKey
	}

	if apiKeys["api_key"] == "" {
		c.JSON(400, gin.H{
			"success": false,
			"message": "Hunter API密钥未配置",
			"error":   "missing_api_key",
		})
		return
	}

	// 设置默认值
	if req.Page == 0 {
		req.Page = 1
	}
	if req.PageSize == 0 {
		req.PageSize = 50
	}

	fmt.Printf("🔍 Hunter搜索 - 查询: %s, 页码: %d, 数量: %d\n", req.Query, req.Page, req.PageSize)

	// 调用Hunter搜索
	hunterResults, total, err := search_engines.HunterSearch(search_engines.HunterParams{
		Query:    req.Query,
		APIKey:   apiKeys["api_key"],
		Page:     req.Page,
		PageSize: req.PageSize,
	})

	if err != nil {
		fmt.Printf("❌ Hunter搜索失败: %v\n", err)
		c.JSON(500, gin.H{
			"success": false,
			"message": fmt.Sprintf("Hunter搜索失败: %v", err),
			"error":   err.Error(),
		})
		return
	}

	// 格式化结果
	var structuredResults []map[string]interface{}
	for i, result := range hunterResults {
		url := result.URL
		if url == "" {
			host := ""
			if result.Domain != "" {
				host = result.Domain
			} else if result.IP != "" {
				host = result.IP
			}

			if host != "" {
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
			"server":          fmt.Sprintf("%v", result.Component),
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

	fmt.Printf("✅ Hunter搜索完成，当前页 %d 条，总数 %d 条\n", len(structuredResults), total)

	c.JSON(200, gin.H{
		"success": true,
		"message": fmt.Sprintf("Hunter搜索完成，当前页 %d 条，总数 %d 条", len(hunterResults), total),
		"results": structuredResults,
		"total":   total,
		"data": gin.H{
			"results": structuredResults,
			"total":   total,
			"engine":  "hunter",
		},
	})
}

// SearchQuark Quark搜索引擎
func (h *SearchEngineHandler) SearchQuark(c *gin.Context) {
	var req struct {
		Query  string `json:"query" binding:"required"`
		Page   int    `json:"page"`
		Size   int    `json:"size"`
		APIKey string `json:"api_key"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{
			"success": false,
			"message": "参数错误",
			"error":   err.Error(),
		})
		return
	}

	// 获取API密钥
	apiKeys := h.loadAPIConfig("quark")
	if req.APIKey != "" {
		apiKeys["api_key"] = req.APIKey
	}

	if apiKeys["api_key"] == "" {
		c.JSON(400, gin.H{
			"success": false,
			"message": "Quark API密钥未配置",
			"error":   "missing_api_key",
		})
		return
	}

	// 设置默认值
	if req.Page == 0 {
		req.Page = 1
	}
	if req.Size == 0 {
		req.Size = 50
	}

	fmt.Printf("🔍 Quark搜索 - 查询: %s, 页码: %d, 数量: %d\n", req.Query, req.Page, req.Size)

	// 调用Quark搜索
	quarkResults, total, err := search_engines.QuarkSearch(search_engines.QuarkParams{
		Query:  req.Query,
		APIKey: apiKeys["api_key"],
		Page:   req.Page,
		Size:   req.Size,
	})

	if err != nil {
		fmt.Printf("❌ Quark搜索失败: %v\n", err)
		c.JSON(500, gin.H{
			"success": false,
			"message": fmt.Sprintf("Quark搜索失败: %v", err),
			"error":   err.Error(),
		})
		return
	}

	// 格式化结果
	var structuredResults []map[string]interface{}
	for i, result := range quarkResults {
		url := ""
		if result.Domain != "" {
			if result.Port == 443 || result.Protocol == "https" {
				url = fmt.Sprintf("https://%s", result.Domain)
			} else {
				url = fmt.Sprintf("http://%s", result.Domain)
			}
		} else if result.IP != "" {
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

	fmt.Printf("✅ Quark搜索完成，当前页 %d 条，总数 %d 条\n", len(structuredResults), total)

	c.JSON(200, gin.H{
		"success": true,
		"message": fmt.Sprintf("Quark搜索完成，当前页 %d 条，总数 %d 条", len(quarkResults), total),
		"results": structuredResults,
		"total":   total,
		"data": gin.H{
			"results": structuredResults,
			"total":   total,
			"engine":  "quark",
		},
	})
}

// SearchShodan Shodan搜索引擎
func (h *SearchEngineHandler) SearchShodan(c *gin.Context) {
	var req struct {
		Query  string `json:"query" binding:"required"`
		Limit  int    `json:"limit"`
		APIKey string `json:"api_key"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{
			"success": false,
			"message": "参数错误",
			"error":   err.Error(),
		})
		return
	}

	// 获取API密钥
	apiKeys := h.loadAPIConfig("shodan")
	if req.APIKey != "" {
		apiKeys["api_key"] = req.APIKey
	}

	if apiKeys["api_key"] == "" {
		c.JSON(400, gin.H{
			"success": false,
			"message": "Shodan API密钥未配置",
			"error":   "missing_api_key",
		})
		return
	}

	// 设置默认值
	if req.Limit == 0 {
		req.Limit = 50
	}

	fmt.Printf("🔍 Shodan搜索 - 查询: %s, 数量: %d\n", req.Query, req.Limit)

	// 调用Shodan搜索
	shodanResults, err := search_engines.ShodanSearch(search_engines.ShodanParams{
		Query:  req.Query,
		APIKey: apiKeys["api_key"],
		Limit:  req.Limit,
	})

	if err != nil {
		fmt.Printf("❌ Shodan搜索失败: %v\n", err)
		c.JSON(500, gin.H{
			"success": false,
			"message": fmt.Sprintf("Shodan搜索失败: %v", err),
			"error":   err.Error(),
		})
		return
	}

	// 格式化结果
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

	fmt.Printf("✅ Shodan搜索完成，找到 %d 条结果\n", len(structuredResults))

	c.JSON(200, gin.H{
		"success": true,
		"message": fmt.Sprintf("Shodan搜索完成，找到 %d 条结果", len(shodanResults)),
		"results": structuredResults,
		"data": gin.H{
			"results": structuredResults,
			"total":   len(structuredResults),
			"engine":  "shodan",
		},
	})
}
