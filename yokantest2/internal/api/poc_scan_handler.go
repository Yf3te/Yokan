package api

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"yokantest2/internal/models"
	"yokantest2/internal/services"
	"yokantest2/pkg/nuclei"
)

// POCScanHandler POC扫描处理器
type POCScanHandler struct {
	DB              *gorm.DB
	UnifiedExecutor *UnifiedToolExecutor
	TaskManager     *POCTaskManager // 🔥 添加POC任务管理器（用于访问Nuclei SDK）
}

type POCReplayRequest struct {
	RequestRaw string `json:"request_raw" binding:"required"`
	DefaultURL string `json:"default_url"`
	TimeoutMS  int    `json:"timeout_ms"`
}

const (
	defaultPOCReplayTimeoutMS = 15000
	maxPOCReplayTimeoutMS     = 60000
	maxPOCReplayRequestBytes  = 256 * 1024
)

// min3 返回两个整数中的最小值
func min3(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// NewPOCScanHandler 创建POC扫描处理器
func NewPOCScanHandler(db *gorm.DB, executor *UnifiedToolExecutor) *POCScanHandler {
	return &POCScanHandler{
		DB:              db,
		UnifiedExecutor: executor,
	}
}

// GetPOCsByFingerprintResult 根据指纹检测结果查询相关POC
func (h *POCScanHandler) GetPOCsByFingerprintResult(c *gin.Context) {
	fingerprintResultID := c.Query("fingerprint_result_id")
	page, pageSize := parsePagination(c, 20, 100)
	if fingerprintResultID == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "请提供fingerprint_result_id参数",
		})
		return
	}

	// 查询指纹检测结果
	var fingerprintResult models.FingerprintResult
	if err := h.DB.Where("id = ?", fingerprintResultID).First(&fingerprintResult).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{
			"success": false,
			"message": "指纹检测结果不存在",
			"error":   err.Error(),
		})
		return
	}

	// 🎯 从Fingerprints JSON字段中提取高置信度产品
	type ProductInfo struct {
		Name       string
		Version    string
		Confidence float64
	}

	var highConfidenceProducts []ProductInfo
	var allProducts []ProductInfo
	productMap := make(map[string]bool) // 去重

	// 1. 解析Fingerprints JSON字段（主要来源）
	if fingerprintResult.Fingerprints != "" {
		var fingerprintMatches []models.FingerprintMatch
		if err := json.Unmarshal([]byte(fingerprintResult.Fingerprints), &fingerprintMatches); err == nil {
			for _, match := range fingerprintMatches {
				productName := strings.ToLower(match.Name)
				productKey := productName

				if !productMap[productKey] {
					productMap[productKey] = true
					product := ProductInfo{
						Name:       productName,
						Version:    match.Version,
						Confidence: match.Confidence,
					}
					allProducts = append(allProducts, product)

					// 🔥 只有置信度 >= 0.6 的指纹参与匹配
					if match.Confidence >= 0.6 {
						highConfidenceProducts = append(highConfidenceProducts, product)
					}
				}
			}
		}
	}

	// 2. 从Server字段补充提取（高置信度）
	if fingerprintResult.Server != "" {
		serverParts := strings.Split(fingerprintResult.Server, "/")
		if len(serverParts) > 0 {
			serverProduct := strings.ToLower(serverParts[0])
			if !productMap[serverProduct] {
				productMap[serverProduct] = true
				product := ProductInfo{
					Name:       serverProduct,
					Version:    "",
					Confidence: 1.0, // Server字段视为高置信度
				}
				allProducts = append(allProducts, product)
				highConfidenceProducts = append(highConfidenceProducts, product)
			}
		}
	}

	// 🎯 根据指纹名称归一化关键词，并在 tags/product/name/template_id/description 中综合匹配
	type PocWithScore struct {
		Poc    models.PocYaml
		Score  float64
		Reason string
	}

	var pocs []models.PocYaml
	var pocScoreList []struct {
		Poc    *PocWithScore
		SevIdx int
	}

	if len(highConfidenceProducts) > 0 {
		pocMap := make(map[uint]*PocWithScore) // 使用map去重并累计分数
		scoreByTerm := make(map[string]float64)
		for _, product := range highConfidenceProducts {
			for term, score := range buildPOCMatchScoreTerms(product.Name, product.Confidence) {
				if scoreByTerm[term] < score {
					scoreByTerm[term] = score
				}
			}
		}
		terms := make([]string, 0, len(scoreByTerm))
		query := h.DB.Model(&models.PocYaml{}).Where("1=0")
		for term := range scoreByTerm {
			terms = append(terms, term)
			query = applyPOCMatchTermQuery(query, term)
		}

		var matchedPOCs []models.PocYaml
		if len(terms) > 0 {
			if err := query.Find(&matchedPOCs).Error; err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{
					"success": false,
					"message": "查询匹配POC失败",
					"error":   err.Error(),
				})
				return
			}
		}

		for _, poc := range matchedPOCs {
			var matchedTerms []string
			var score float64
			for term, termScore := range scoreByTerm {
				matchedFields := pocMatchedFields(poc, term)
				if len(matchedFields) > 0 {
					score += termScore
					matchedTerms = append(matchedTerms, fmt.Sprintf("%s[%s]", term, strings.Join(matchedFields, "/")))
				}
			}
			if score == 0 {
				continue
			}
			pocMap[poc.ID] = &PocWithScore{
				Poc:    poc,
				Score:  score,
				Reason: fmt.Sprintf("关键词匹配: %s", strings.Join(matchedTerms, ", ")),
			}
		}

		// 🎯 排序：先按相关性评分，再按严重程度，最后按时间
		for _, item := range pocMap {
			severityOrder := map[string]int{
				"critical": 1, "high": 2, "medium": 3, "low": 4, "info": 5,
			}
			sevIdx := severityOrder[strings.ToLower(item.Poc.Severity)]
			if sevIdx == 0 {
				sevIdx = 5
			}
			pocScoreList = append(pocScoreList, struct {
				Poc    *PocWithScore
				SevIdx int
			}{Poc: item, SevIdx: sevIdx})
		}

		sort.Slice(pocScoreList, func(i, j int) bool {
			// 相关性评分差异明显时，优先按评分排序
			if pocScoreList[i].Poc.Score-pocScoreList[j].Poc.Score > 1.0 {
				return pocScoreList[i].Poc.Score > pocScoreList[j].Poc.Score
			}
			// 评分接近时，按严重程度排序
			if pocScoreList[i].SevIdx != pocScoreList[j].SevIdx {
				return pocScoreList[i].SevIdx < pocScoreList[j].SevIdx
			}
			// 严重程度相同，按时间排序
			return pocScoreList[i].Poc.Poc.CreatedAt.After(pocScoreList[j].Poc.Poc.CreatedAt)
		})

		// 构建返回的POC列表
		for _, item := range pocScoreList {
			pocs = append(pocs, item.Poc.Poc)
		}
	}

	// 解析指纹详情用于返回
	var fingerprintMatches []models.FingerprintMatch
	if fingerprintResult.Fingerprints != "" {
		json.Unmarshal([]byte(fingerprintResult.Fingerprints), &fingerprintMatches)
	}

	// 构建产品列表用于前端展示
	var displayProducts []string
	for _, p := range highConfidenceProducts {
		if p.Version != "" {
			displayProducts = append(displayProducts, fmt.Sprintf("%s v%s (%.0f%%)", p.Name, p.Version, p.Confidence*100))
		} else {
			displayProducts = append(displayProducts, fmt.Sprintf("%s (%.0f%%)", p.Name, p.Confidence*100))
		}
	}

	// 构建返回的POC列表（附带匹配信息）
	type PocWithMatchInfo struct {
		models.PocYaml
		MatchScore  float64 `json:"match_score,omitempty"`
		MatchReason string  `json:"match_reason,omitempty"`
	}

	var pocsWithInfo []PocWithMatchInfo
	for _, item := range pocScoreList {
		pocsWithInfo = append(pocsWithInfo, PocWithMatchInfo{
			PocYaml:     item.Poc.Poc,
			MatchScore:  item.Poc.Score,
			MatchReason: item.Poc.Reason,
		})
	}

	total := len(pocsWithInfo)
	start := (page - 1) * pageSize
	if start > total {
		start = total
	}
	end := start + pageSize
	if end > total {
		end = total
	}
	pagedPOCs := pocsWithInfo[start:end]

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data": gin.H{
			"fingerprint": gin.H{
				"id":                       fingerprintResult.ID,
				"products":                 displayProducts,
				"high_confidence_products": highConfidenceProducts,
				"all_products":             allProducts,
				"server":                   fingerprintResult.Server,
				"url":                      fingerprintResult.URL,
				"fingerprint_count":        len(fingerprintMatches),
				"fingerprint_detail":       fingerprintMatches,
			},
			"pocs":      pagedPOCs,
			"total":     total,
			"page":      page,
			"page_size": pageSize,
			"matching_strategy": gin.H{
				"confidence_threshold":  0.6,
				"high_confidence_count": len(highConfidenceProducts),
				"all_fingerprint_count": len(allProducts),
				"matching_description":  "基于高置信度指纹（≥60%）归一化产品名/别名，并综合匹配tags、product、name、template_id、description",
				"scoring_rule":          "完整产品名(5分)、核心产品词/别名(3-4.5分)，多字段命中累加",
			},
		},
	})
}

// BuildNucleiCommand 构建Nuclei扫描命令
func (h *POCScanHandler) BuildNucleiCommand(c *gin.Context) {
	var req struct {
		Target      string   `json:"target" binding:"required"`
		Products    []string `json:"products"`     // 产品名列表
		Severity    []string `json:"severity"`     // 严重程度过滤
		Tags        []string `json:"tags"`         // 标签过滤
		POCIDs      []uint   `json:"poc_ids"`      // 指定POC ID列表
		TemplateDir string   `json:"template_dir"` // nuclei-templates目录路径
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "请求参数错误",
			"error":   err.Error(),
		})
		return
	}

	// 构建nuclei命令参数
	args := []string{"-u", req.Target, "-jsonl"}

	// 如果指定了POC ID，使用数据库中的模板路径
	if len(req.POCIDs) > 0 {
		var pocs []models.PocYaml
		if err := h.DB.Where("id IN ?", req.POCIDs).Find(&pocs).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{
				"success": false,
				"message": "查询POC失败",
				"error":   err.Error(),
			})
			return
		}

		// 按template_id分组构建参数
		templateIDs := make([]string, 0)
		for _, poc := range pocs {
			if poc.TemplateID != "" {
				templateIDs = append(templateIDs, poc.TemplateID)
			}
		}

		if len(templateIDs) > 0 {
			args = append(args, "-id", strings.Join(templateIDs, ","))
		}
	} else {
		// 根据产品名构建标签过滤
		if len(req.Products) > 0 {
			// 将产品名转换为小写标签
			tags := make([]string, 0)
			for _, product := range req.Products {
				tags = append(tags, strings.ToLower(product))
			}
			args = append(args, "-tags", strings.Join(tags, ","))
		}

		// 添加用户指定的标签
		if len(req.Tags) > 0 {
			if len(req.Products) == 0 {
				args = append(args, "-tags", strings.Join(req.Tags, ","))
			} else {
				// 合并标签
				allTags := append(req.Tags, args[len(args)-1])
				args[len(args)-1] = strings.Join(allTags, ",")
			}
		}
	}

	// 严重程度过滤
	if len(req.Severity) > 0 {
		args = append(args, "-severity", strings.Join(req.Severity, ","))
	}

	// 模板目录
	if req.TemplateDir != "" {
		args = append(args, "-t", req.TemplateDir)
	}

	// 其他推荐参数
	args = append(args, "-c", "10")       // 并发10
	args = append(args, "-rl", "150")     // 速率限制150/s
	args = append(args, "-timeout", "30") // 30秒超时
	args = append(args, "-ni")            // 禁用交互式模板

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data": gin.H{
			"command": "nuclei " + strings.Join(args, " "),
			"args":    args,
		},
	})
}

// ExecutePOCScan 执行POC扫描（通过工具管理的nuclei工具）
func (h *POCScanHandler) ExecutePOCScan(c *gin.Context) {
	var req struct {
		Target         string   `json:"target" binding:"required"`
		Products       []string `json:"products"`
		Severity       []string `json:"severity"`
		POCIDs         []uint   `json:"poc_ids"`
		NucleiToolName string   `json:"nuclei_tool_name"` // 工具管理中的nuclei工具名称
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "请求参数错误",
			"error":   err.Error(),
		})
		return
	}

	// 查找nuclei工具
	nucleiToolName := req.NucleiToolName
	if nucleiToolName == "" {
		nucleiToolName = "nuclei" // 默认工具名
	}

	var nucleiTool models.Tool
	if err := h.DB.Where("LOWER(name) = LOWER(?) AND execution_type = ?", nucleiToolName, "external").First(&nucleiTool).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{
			"success": false,
			"message": fmt.Sprintf("未找到nuclei工具，请先在工具管理中导入nuclei工具（名称：%s）", nucleiToolName),
			"error":   err.Error(),
		})
		return
	}

	// 构建nuclei命令参数
	args := []string{"-u", req.Target, "-jsonl"}

	if len(req.POCIDs) > 0 {
		// 查询POC
		var pocs []models.PocYaml
		if err := h.DB.Where("id IN ?", req.POCIDs).Find(&pocs).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{
				"success": false,
				"message": "查询POC失败",
				"error":   err.Error(),
			})
			return
		}

		if len(pocs) > 0 {
			templateIDs := make([]string, 0)

			// 🔥 使用持久化缓存（所有POC在根目录）
			for _, poc := range pocs {
				if poc.TemplateID != "" {
					templateIDs = append(templateIDs, poc.TemplateID)
				}
			}

			if len(templateIDs) == 0 {
				c.JSON(http.StatusBadRequest, gin.H{
					"success": false,
					"message": "未找到有效的POC模板ID",
				})
				return
			}

			// 使用持久化缓存目录
			args = append(args, "-t", "cache/nuclei_templates")
			args = append(args, "-id", strings.Join(templateIDs, ","))

			log.Printf("🎯 快速扫描使用持久化缓存: %d个POC, 模板ID前3个: %v", len(templateIDs), templateIDs[:min3(len(templateIDs), 3)])
		}
	} else if len(req.Products) > 0 {
		// 根据产品名构建标签
		tags := make([]string, 0)
		for _, product := range req.Products {
			tags = append(tags, strings.ToLower(product))
		}
		args = append(args, "-tags", strings.Join(tags, ","))
	}

	// 严重程度
	if len(req.Severity) > 0 {
		args = append(args, "-severity", strings.Join(req.Severity, ","))
	}

	// 推荐参数
	args = append(args, "-c", "10", "-rl", "150", "-timeout", "30", "-ni")

	// 通过统一执行器执行
	params := map[string]interface{}{
		"command": strings.Join(args, " "),
		"target":  req.Target,
	}

	result, err := h.UnifiedExecutor.ExecuteTool(nucleiTool.Name, params)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "执行POC扫描失败",
			"error":   err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "POC扫描完成",
		"data":    result,
	})
}

// GetSuggestedPOCs 获取推荐的POC（根据指纹检测历史）
func (h *POCScanHandler) GetSuggestedPOCs(c *gin.Context) {
	projectIDStr := c.Query("project_id")

	var productList []string

	if projectIDStr != "" {
		// 查询项目的所有指纹检测结果
		projectID, _ := strconv.Atoi(projectIDStr)
		var fingerprintResults []models.FingerprintResult

		if err := h.DB.Where("project_id = ?", projectID).Find(&fingerprintResults).Error; err == nil {
			// 从Server字段提取产品名
			productMap := make(map[string]bool)
			for _, result := range fingerprintResults {
				if result.Server != "" {
					// 从Server字段提取产品信息（如"nginx/1.18.0"）
					serverParts := strings.Split(result.Server, "/")
					if len(serverParts) > 0 {
						productMap[strings.ToLower(serverParts[0])] = true
					}
				}
			}

			for product := range productMap {
				productList = append(productList, product)
			}
		}
	}

	if len(productList) == 0 {
		c.JSON(http.StatusOK, gin.H{
			"success": true,
			"data": gin.H{
				"pocs":     []models.PocYaml{},
				"products": []string{},
				"total":    0,
			},
		})
		return
	}

	// 查询相关POC
	var pocs []models.PocYaml
	query := h.DB.Model(&models.PocYaml{})

	// 构建OR条件
	for i, product := range productList {
		productLower := strings.ToLower(product)
		if i == 0 {
			query = query.Where("LOWER(product) LIKE ? OR LOWER(tags) LIKE ?", "%"+productLower+"%", "%"+productLower+"%")
		} else {
			query = query.Or("LOWER(product) LIKE ? OR LOWER(tags) LIKE ?", "%"+productLower+"%", "%"+productLower+"%")
		}
	}

	if err := query.Order("CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END").
		Limit(100).Find(&pocs).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "查询POC失败",
			"error":   err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data": gin.H{
			"pocs":     pocs,
			"products": productList,
			"total":    len(pocs),
		},
	})
}

// TestPOC POC测试接口（使用Nuclei SDK）
func (h *POCScanHandler) TestPOC(c *gin.Context) {
	var req struct {
		POCContent string   `json:"poc_content" binding:"required"`
		Targets    []string `json:"targets" binding:"required"`
		ScanParams struct {
			RateLimit int `json:"rateLimit"`
		} `json:"scan_params"`
		Async bool `json:"async"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "参数错误",
			"error":   err.Error(),
		})
		return
	}

	if len(req.Targets) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "目标列表不能为空",
		})
		return
	}

	log.Printf("🔥 POC测试请求: %d 个目标", len(req.Targets))

	if req.Async {
		if h.TaskManager == nil {
			c.JSON(http.StatusInternalServerError, gin.H{
				"success": false,
				"message": "POC任务管理器未初始化",
			})
			return
		}
		scanParamsJSON, _ := json.Marshal(req.ScanParams)
		task := &models.POCScanTask{
			TaskName:       fmt.Sprintf("自定义POC测试-%s", time.Now().Format("20060102-150405")),
			TaskKind:       "custom_poc_test",
			Target:         strings.Join(req.Targets, "\n"),
			POCIDs:         "[]",
			POCCount:       1,
			NucleiToolName: "nuclei",
			CustomPOC:      req.POCContent,
			ScanParams:     string(scanParamsJSON),
			Status:         "pending",
			Progress:       0,
		}
		if err := h.TaskManager.SubmitTask(task); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{
				"success": false,
				"message": "提交POC测试任务失败",
				"error":   err.Error(),
			})
			return
		}
		c.JSON(http.StatusOK, gin.H{
			"success": true,
			"message": "POC测试任务已提交",
			"data": gin.H{
				"task_id":   task.ID,
				"task_name": task.TaskName,
				"status":    task.Status,
			},
		})
		return
	}

	// 🔥 打印POC内容的前5行（调试用）
	pocLines := strings.Split(req.POCContent, "\n")
	previewLines := pocLines
	if len(pocLines) > 5 {
		previewLines = pocLines[:5]
	}
	log.Printf("📄 POC内容预览:\n%s\n...", strings.Join(previewLines, "\n"))

	// 🔥 优先使用Nuclei SDK执行测试
	var allResults []interface{}
	var totalScanned int

	if h.TaskManager != nil && h.TaskManager.SDKExecutor != nil {
		log.Printf("✅ 使用Nuclei SDK进行POC测试")

		// 1. 将POC YAML保存到临时目录
		tempDir := filepath.Join("cache", "temp_pocs")
		if err := os.MkdirAll(tempDir, 0755); err != nil {
			log.Printf("❌ 创建临时目录失败: %v", err)
			c.JSON(http.StatusInternalServerError, gin.H{
				"success": false,
				"message": "创建临时目录失败",
			})
			return
		}

		tempFile := filepath.Join(tempDir, fmt.Sprintf("test_%d.yaml", time.Now().UnixNano()))
		if err := os.WriteFile(tempFile, []byte(req.POCContent), 0644); err != nil {
			log.Printf("❌ 保存临时POC文件失败: %v", err)
			c.JSON(http.StatusInternalServerError, gin.H{
				"success": false,
				"message": "保存POC文件失败",
			})
			return
		}
		// 🔥 暂时不删除临时文件（用于调试Nuclei SDK模板加载问题）
		// TODO: 调试完成后恢复删除逻辑
		// defer func() {
		// 	if err := os.Remove(tempFile); err != nil {
		// 		log.Printf("⚠️ 删除临时POC文件失败: %v", err)
		// 	} else {
		// 		log.Printf("🗑️ 临时POC文件已清理: %s", tempFile)
		// 	}
		// }()
		log.Printf("⚠️ 临时POC文件未删除（调试模式）: %s", tempFile)

		log.Printf("📝 临时POC文件: %s", tempFile)

		// 🔥 验证文件是否真的写入成功
		if fileInfo, err := os.Stat(tempFile); err == nil {
			log.Printf("✅ 文件验证成功: 大小=%d bytes", fileInfo.Size())
		} else {
			log.Printf("❌ 文件验证失败: %v", err)
		}

		// 🔥 列出临时目录中的所有文件（调试用）
		if files, err := os.ReadDir(tempDir); err == nil {
			log.Printf("📁 临时目录 %s 中的文件:", tempDir)
			for _, file := range files {
				log.Printf("  - %s", file.Name())
			}
		}

		// 2. 为临时POC创建专用的SDK Executor
		tempSDK, err := nuclei.NewSDKExecutor(tempDir)
		if err != nil {
			log.Printf("❌ 创建临时SDK Executor失败: %v", err)
			c.JSON(http.StatusInternalServerError, gin.H{
				"success": false,
				"message": "创建SDK Executor失败",
			})
			return
		}

		// 🔥 不调用Initialize()，让ScanWithTemplateIDs自己创建引擎

		// 3. 🔥 批量扫描所有目标（一次性加载引擎，提高性能）
		ctx := context.Background()
		log.Printf("🚀 开始批量扫描 %d 个目标（使用ScanWithTemplateIDs批量模式）...", len(req.Targets))

		// 🔥 合并所有目标为一个字符串（用换行符分隔）
		targetString := strings.Join(req.Targets, "\n")

		// 🔥 使用ScanWithTemplateIDs批量扫描（传入nil使用所有模板）
		results, err := tempSDK.ScanWithTemplateIDs(
			ctx,
			targetString,
			nil, // 使用所有模板
			func(result *nuclei.ScanResult) {
				if result != nil {
					log.Printf("📋 发现漏洞: %s on %s", result.TemplateID, result.Host)
				}
			},
			func(current, total int, message string) {
				// 进度回调
				if current == 1 { // 只在首次打印
					log.Printf("📊 进度: %d/%d - %s", current, total, message)
				}
			},
		)

		totalScanned = len(req.Targets)

		if err != nil {
			log.Printf("❌ 批量扫描失败: %v", err)
			c.JSON(http.StatusInternalServerError, gin.H{
				"success": false,
				"message": "POC测试失败",
				"error":   err.Error(),
			})
			return
		}

		// 4. 转换SDK结果为标准格式
		// 🔥 创建目标映射，用于跟踪哪些目标没有发现漏洞
		targetMap := make(map[string]bool)
		for _, target := range req.Targets {
			targetMap[target] = false
		}

		// 处理有漏洞的结果
		for _, sdkResult := range results {
			targetMap[sdkResult.Host] = true // 标记该目标发现了漏洞

			resultMap := map[string]interface{}{
				"target":            sdkResult.Host,
				"matched":           true,
				"template_id":       sdkResult.TemplateID,
				"name":              sdkResult.TemplateName,
				"severity":          sdkResult.Severity,
				"host":              sdkResult.Host,
				"matcher_name":      sdkResult.MatcherName,
				"type":              sdkResult.Type,
				"extracted_results": sdkResult.ExtractedResults,
				"timestamp":         sdkResult.Timestamp.Format(time.RFC3339),
			}

			// 添加元数据
			if sdkResult.Metadata != nil {
				resultMap["metadata"] = sdkResult.Metadata
			}

			allResults = append(allResults, resultMap)
		}

		// 为没有发现漏洞的目标添加记录
		for target, found := range targetMap {
			if !found {
				allResults = append(allResults, map[string]interface{}{
					"target":  target,
					"matched": false,
					"message": "未发现漏洞",
				})
			}
		}

		log.Printf("✅ Nuclei SDK POC测试完成: 扫描了 %d 个目标，共 %d 个结果", totalScanned, len(allResults))

	} else {
		// 回退到命令行工具
		log.Printf("⚠️ Nuclei SDK不可用，使用命令行工具")

		params := map[string]interface{}{
			"yaml_content": req.POCContent,
			"targets":      strings.Join(req.Targets, ","),
			"rate_limit":   req.ScanParams.RateLimit,
		}

		if params["rate_limit"] == 0 {
			params["rate_limit"] = 150
		}

		result, err := h.UnifiedExecutor.ExecuteTool("Nuclei", params)
		if err != nil {
			log.Printf("❌ POC测试失败: %v", err)
			c.JSON(http.StatusInternalServerError, gin.H{
				"success": false,
				"message": "POC测试失败",
				"error":   err.Error(),
			})
			return
		}

		// 解析命令行工具结果
		if resultsData, ok := result["results"]; ok {
			if resultsArray, ok := resultsData.([]interface{}); ok {
				allResults = resultsArray
			}
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": fmt.Sprintf("POC测试完成，共扫描 %d 个目标，发现 %d 个结果", len(req.Targets), len(allResults)),
		"data":    allResults,
	})
}

// ReplayRequest 重放 POC 测试结果中的原始 HTTP 请求，方便前端 Repeater 调试
func (h *POCScanHandler) ReplayRequest(c *gin.Context) {
	var req POCReplayRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "参数错误",
			"error":   err.Error(),
		})
		return
	}

	req.RequestRaw = strings.TrimSpace(req.RequestRaw)
	if req.RequestRaw == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "request_raw 不能为空",
		})
		return
	}

	if len([]byte(req.RequestRaw)) > maxPOCReplayRequestBytes {
		c.JSON(http.StatusRequestEntityTooLarge, gin.H{
			"success": false,
			"message": "request_raw 超过大小限制",
			"limit":   maxPOCReplayRequestBytes,
		})
		return
	}

	if req.TimeoutMS <= 0 {
		req.TimeoutMS = defaultPOCReplayTimeoutMS
	}
	if req.TimeoutMS > maxPOCReplayTimeoutMS {
		req.TimeoutMS = maxPOCReplayTimeoutMS
	}

	replayRes, err := services.ReplayRawHTTPRequest(
		req.RequestRaw,
		req.DefaultURL,
		time.Duration(req.TimeoutMS)*time.Millisecond,
	)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": "请求重放失败",
			"error":   err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "请求重放完成",
		"data": gin.H{
			"parsed_url":   replayRes.ParsedURL,
			"request_raw":  replayRes.RequestRaw,
			"response_raw": replayRes.ResponseRaw,
			"status_code":  replayRes.StatusCode,
			"duration_ms":  replayRes.DurationMS,
			"truncated":    replayRes.Truncated,
			"content_type": replayRes.ContentType,
			"content_size": replayRes.ContentSize,
		},
	})
}
