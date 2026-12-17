package api

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"yokantest2/internal/fingerprint"
	"yokantest2/internal/models"
	"yokantest2/internal/services"
	"yokantest2/internal/taskqueue"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/hibiken/asynq"
	"gorm.io/gorm"
)

// FingerprintAPIHandler 指纹识别API处理器
type FingerprintAPIHandler struct {
	DB              *gorm.DB
	Engine          *fingerprint.FingerprintEngine
	TaskManager     *POCTaskManager       // 🔥 POC任务管理器
	TaskClient      *taskqueue.TaskClient // 🔥 asynq 任务客户端
	reloadScheduled bool                  // 是否已安排重载
	lastReload      time.Time             // 上次重载时间
	reloadMu        sync.Mutex            // 重载互斥锁
}

func applyFingerprintScreenshotMeta(result *models.FingerprintResult, meta services.SiteScreenshotMeta) {
	if result == nil {
		return
	}
	result.ScreenshotURL = meta.URL
	result.ScreenshotPath = meta.Path
	result.ScreenshotCapturedAt = meta.CapturedAt
	result.ScreenshotError = meta.Error
	if meta.URL != "" {
		result.Screenshot = meta.URL
	}
}

// NewFingerprintAPIHandler 创建新的指纹识别API处理器
func NewFingerprintAPIHandler(db *gorm.DB) *FingerprintAPIHandler {
	return &FingerprintAPIHandler{
		DB:         db,
		Engine:     fingerprint.NewFingerprintEngine(db),
		lastReload: time.Now(),
	}
}

// 🔥 读取指纹引擎配置（从global-config.json文件）
func (h *FingerprintAPIHandler) loadEngineConfig(userID uint) map[string]interface{} {
	// 🔥 方案一：从global-config.json文件读取
	configFile := "data/global-config.json"

	data, err := os.ReadFile(configFile)
	if err != nil {
		fmt.Printf("⚠️ 读取配置文件失败: %v，使用默认值\n", err)
		return map[string]interface{}{
			"maxWorkers":    10,
			"scanMode":      "precise",
			"auto_poc_scan": false,
		}
	}

	var globalConfig map[string]interface{}
	if err := json.Unmarshal(data, &globalConfig); err != nil {
		fmt.Printf("⚠️ 解析配置文件失败: %v，使用默认值\n", err)
		return map[string]interface{}{
			"maxWorkers":    10,
			"scanMode":      "precise",
			"auto_poc_scan": false,
		}
	}

	// 提取fingerprint_engine配置
	if engineConfig, ok := globalConfig["fingerprint_engine"].(map[string]interface{}); ok {
		fmt.Printf("✅ 从global-config.json加载配置: max_workers=%v, mode=%v, auto_poc_scan=%v\n",
			engineConfig["max_workers"], engineConfig["mode"], engineConfig["auto_poc_scan"])

		// 转换为内部使用的格式
		result := make(map[string]interface{})

		// 🔥 最大并发数（优先读取max_workers，兼容max_threads）
		if maxWorkers, ok := engineConfig["max_workers"].(float64); ok {
			result["maxWorkers"] = maxWorkers // 保持float64类型，BatchScan中会转换
			result["concurrency"] = maxWorkers
		} else if maxThreads, ok := engineConfig["max_threads"].(float64); ok {
			result["maxWorkers"] = maxThreads
			result["concurrency"] = maxThreads
		}

		// 扫描模式
		if mode, ok := engineConfig["mode"].(string); ok {
			result["scanMode"] = mode
		}

		// 🔥 自动POC扫描开关
		if autoPOCScan, ok := engineConfig["auto_poc_scan"].(bool); ok {
			result["auto_poc_scan"] = autoPOCScan
		} else {
			// 默认关闭
			result["auto_poc_scan"] = false
		}

		// 🔥 传递更多配置
		if requestTimeout, ok := engineConfig["request_timeout"].(float64); ok {
			result["request_timeout"] = requestTimeout
		}
		if connectTimeout, ok := engineConfig["connect_timeout"].(float64); ok {
			result["connect_timeout"] = connectTimeout
		}
		if requestDelay, ok := engineConfig["request_delay"].(float64); ok {
			result["request_delay"] = requestDelay
		}

		fmt.Printf("📊 返回用户配置: %+v\n", result)
		return result
	}

	fmt.Printf("⚠️ 配置文件中未找到fingerprint_engine，使用默认值\n")
	return map[string]interface{}{
		"maxWorkers":    10,
		"scanMode":      "precise",
		"auto_poc_scan": false,
	}
}

// ScanSingleURL 扫描单个URL
func (h *FingerprintAPIHandler) ScanSingleURL(c *gin.Context) {
	var req struct {
		URL               string `json:"url" binding:"required"`
		ProjectID         string `json:"project_id"`
		TaskID            string `json:"task_id"`
		ScanMode          string `json:"scan_mode"`
		CaptureScreenshot bool   `json:"capture_screenshot"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "参数错误",
			"error":   err.Error(),
		})
		return
	}

	// 设置默认扫描模式 - 统一使用精准识别
	if req.ScanMode == "" {
		req.ScanMode = "precise"
	}

	// 转换字符串ID为uint（简化处理）
	projectID, _ := strconv.ParseUint(req.ProjectID, 10, 32)
	taskID, _ := strconv.ParseUint(req.TaskID, 10, 32)

	result, err := h.Engine.ScanTarget(req.URL, uint(projectID), uint(taskID), req.ScanMode)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "指纹识别失败",
			"error":   err.Error(),
		})
		return
	}

	if req.CaptureScreenshot && result != nil && toolHTTPResultCanScreenshot(result.URL, result.StatusCode) {
		meta := services.CaptureSiteScreenshot(context.Background(), result.URL, services.SiteScreenshotOptions{
			Timeout: 15 * time.Second,
		})
		applyFingerprintScreenshotMeta(result, meta)
		if meta.URL != "" {
			if h.DB != nil {
				if result.ID != 0 {
					_ = h.DB.Model(result).Update("screenshot", meta.URL).Error
				} else {
					_ = h.DB.Model(&models.FingerprintResult{}).
						Where("url = ? AND project_id = ? AND task_id = ?", result.URL, result.ProjectID, result.TaskID).
						Update("screenshot", meta.URL).Error
				}
			}
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "指纹识别完成",
		"data":    result,
	})
}

// ScanBatchURLs 批量扫描URL（异步，通过 asynq + Redis 队列）
func (h *FingerprintAPIHandler) ScanBatchURLs(c *gin.Context) {
	var req struct {
		URLs              []string `json:"urls" binding:"required"`
		ProjectID         string   `json:"project_id"`
		TaskID            string   `json:"task_id"`
		ScanMode          string   `json:"scan_mode"`
		CaptureScreenshot bool     `json:"capture_screenshot"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "参数错误",
			"error":   err.Error(),
		})
		return
	}

	// 转换字符串ID为uint
	projectID, _ := strconv.ParseUint(req.ProjectID, 10, 32)
	taskDBID, _ := strconv.ParseUint(req.TaskID, 10, 32)

	// 生成异步任务 ID
	asyncTaskID := uuid.New().String()

	// 创建 DB 记录
	h.DB.Create(&models.AsyncTask{
		ID:     asyncTaskID,
		Type:   taskqueue.TypeFingerprintBatch,
		Status: "pending",
	})

	// 构建载荷并入队
	payload, _ := json.Marshal(taskqueue.FingerprintBatchPayload{
		TaskID:            asyncTaskID,
		URLs:              req.URLs,
		ProjectID:         uint(projectID),
		TaskDBID:          uint(taskDBID),
		ScanMode:          req.ScanMode,
		UserID:            1,
		CaptureScreenshot: req.CaptureScreenshot,
	})

	if h.TaskClient != nil {
		_, err := h.TaskClient.EnqueueTask(taskqueue.TypeFingerprintBatch, payload,
			asynq.MaxRetry(0),
			asynq.Timeout(30*time.Minute),
			asynq.Queue("critical"),
		)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{
				"success": false,
				"message": "任务入队失败",
				"error":   err.Error(),
			})
			return
		}
	}

	taskqueue.SetTaskStatus(asyncTaskID, taskqueue.TypeFingerprintBatch, "pending", 0, "等待执行")

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "指纹批量扫描任务已提交",
		"task_id": asyncTaskID,
	})
}

// GetFingerprintResults 获取指纹识别结果
func (h *FingerprintAPIHandler) GetFingerprintResults(c *gin.Context) {
	projectID := c.Query("project_id")
	taskID := c.Query("task_id")
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "20"))

	query := h.DB.Model(&models.FingerprintResult{})

	// 过滤条件
	if projectID != "" {
		query = query.Where("project_id = ?", projectID)
	}
	if taskID != "" {
		query = query.Where("task_id = ?", taskID)
	}

	// 分页
	offset := (page - 1) * pageSize
	var results []models.FingerprintResult
	var total int64

	query.Count(&total)
	if err := query.Order("created_at DESC").Offset(offset).Limit(pageSize).Find(&results).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "获取结果失败",
			"error":   err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data": gin.H{
			"results":   results,
			"total":     total,
			"page":      page,
			"page_size": pageSize,
		},
	})
}

// GetFingerprintRules 获取指纹规则列表
func (h *FingerprintAPIHandler) GetFingerprintRules(c *gin.Context) {
	// 🔥 检查数据库连接
	if h.DB == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"success": false,
			"message": "数据库未连接，请检查PostgreSQL服务是否正在运行",
		})
		return
	}

	category := c.Query("category")
	search := c.Query("search")
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "50"))

	fmt.Printf("📊 指纹规则查询参数: page=%d, page_size=%d, load_all=%s\n", page, pageSize, c.Query("load_all"))

	// 如果传递了特殊参数要求获取全部，设置一个很大的值
	if c.Query("load_all") == "true" {
		pageSize = 100000 // 足够大的数字来获取所有规则
		fmt.Printf("✅ 启用加载全部模式，page_size设置为: %d\n", pageSize)
	}

	query := h.DB.Model(&models.FingerprintRule{})

	// 过滤条件
	if category != "" {
		query = query.Where("category = ?", category)
	}

	// 搜索条件
	if search != "" {
		searchPattern := "%" + search + "%"
		query = query.Where("(name LIKE ? OR category LIKE ? OR author LIKE ?)",
			searchPattern, searchPattern, searchPattern)

		if len(search) > 2 {
			query = query.Or("description LIKE ?", searchPattern)
		}
	}

	// 先查询数据（性能优化：避免先COUNT）
	offset := (page - 1) * pageSize
	var rules []models.FingerprintRule

	fmt.Printf("🔍 开始查询指纹规则，offset=%d, limit=%d\n", offset, pageSize)

	if err := query.Order("priority DESC, name ASC").Offset(offset).Limit(pageSize).Find(&rules).Error; err != nil {
		fmt.Printf("❌ 指纹规则查询失败: %v\n", err)
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "获取规则失败",
			"error":   err.Error(),
		})
		return
	}

	fmt.Printf("✅ 指纹规则查询成功，返回 %d 条记录\n", len(rules))

	// 只在第一页或有搜索条件时计算总数
	var total int64
	if page == 1 || search != "" || category != "" {
		if len(rules) < pageSize && page == 1 {
			// 第一页返回数据少于pageSize，说明总数就是这么多
			total = int64(len(rules))
		} else {
			// 重新构建query进行count
			countQuery := h.DB.Model(&models.FingerprintRule{})
			if category != "" {
				countQuery = countQuery.Where("category = ?", category)
			}
			if search != "" {
				searchPattern := "%" + search + "%"
				countQuery = countQuery.Where("(name LIKE ? OR category LIKE ? OR author LIKE ?)",
					searchPattern, searchPattern, searchPattern)
				if len(search) > 2 {
					countQuery = countQuery.Or("description LIKE ?", searchPattern)
				}
			}
			countQuery.Count(&total)
		}
	} else {
		// 非第一页，使用估算值
		total = int64(pageSize * 100)
	}

	fmt.Printf("📋 指纹规则查询完成: 总数=%d, 返回数量=%d, 页码=%d, 每页=%d\n", total, len(rules), page, pageSize)

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data": gin.H{
			"rules":     rules,
			"total":     total,
			"page":      page,
			"page_size": pageSize,
		},
	})
}

// GetFingerprintRule 获取单条指纹规则
func (h *FingerprintAPIHandler) GetFingerprintRule(c *gin.Context) {
	idStr := c.Param("id")
	id, err := strconv.ParseUint(idStr, 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "无效的规则ID",
			"error":   err.Error(),
		})
		return
	}

	var rule models.FingerprintRule
	if err := h.DB.First(&rule, uint(id)).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			c.JSON(http.StatusNotFound, gin.H{
				"success": false,
				"message": "指纹规则不存在",
			})
		} else {
			c.JSON(http.StatusInternalServerError, gin.H{
				"success": false,
				"message": "查询规则失败",
				"error":   err.Error(),
			})
		}
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "获取规则成功",
		"data":    rule,
	})
}

// CreateFingerprintRule 创建指纹规则
func (h *FingerprintAPIHandler) CreateFingerprintRule(c *gin.Context) {
	var rule models.FingerprintRule
	if err := c.ShouldBindJSON(&rule); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "参数错误",
			"error":   err.Error(),
		})
		return
	}

	// 验证规则格式 - 使用增强的JSON解析
	if err := validateRulesFormat(rule.Rules); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "规则格式错误",
			"error":   err.Error(),
		})
		return
	}

	if err := h.DB.Create(&rule).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "创建规则失败",
			"error":   err.Error(),
		})
		return
	}

	// 🔥 使用热更新机制（毫秒级，立即生效）
	if err := h.Engine.HotReloadSingleRule(rule.ID); err != nil {
		fmt.Printf("⚠️ 热添加指纹规则失败: %v，将使用全量重载\n", err)
		h.scheduleReload()
	} else {
		fmt.Printf("✅ 热添加成功，规则已即时生效\n")
	}

	c.JSON(http.StatusCreated, gin.H{
		"success": true,
		"message": "创建规则成功",
		"data":    rule,
	})
}

// UpdateFingerprintRule 更新指纹规则
func (h *FingerprintAPIHandler) UpdateFingerprintRule(c *gin.Context) {
	idStr := c.Param("id")
	id, err := strconv.ParseUint(idStr, 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "无效的规则ID",
			"error":   err.Error(),
		})
		return
	}

	var rule models.FingerprintRule
	if err := h.DB.First(&rule, uint(id)).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{
			"success": false,
			"message": "规则不存在",
		})
		return
	}

	var updateData models.FingerprintRule
	if err := c.ShouldBindJSON(&updateData); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "参数错误",
			"error":   err.Error(),
		})
		return
	}

	// 验证规则格式 - 使用增强的JSON解析
	if updateData.Rules != "" {
		if err := validateRulesFormat(updateData.Rules); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{
				"success": false,
				"message": "规则格式错误",
				"error":   err.Error(),
			})
			return
		}
	}

	if err := h.DB.Model(&rule).Updates(updateData).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "更新规则失败",
			"error":   err.Error(),
		})
		return
	}

	// 🔥 使用热更新机制（毫秒级，立即生效）
	if err := h.Engine.HotReloadSingleRule(uint(id)); err != nil {
		fmt.Printf("⚠️ 热更新指纹规则失败: %v，将使用全量重载\n", err)
		h.scheduleReload() // 热更新失败时回退到全量重载
	} else {
		fmt.Printf("✅ 热更新成功，规则已即时生效\n")
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "更新规则成功",
		"data":    rule,
	})
}

// DeleteFingerprintRule 删除指纹规则
func (h *FingerprintAPIHandler) DeleteFingerprintRule(c *gin.Context) {
	idStr := c.Param("id")
	id, err := strconv.ParseUint(idStr, 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "无效的规则ID",
			"error":   err.Error(),
		})
		return
	}

	if err := h.DB.Delete(&models.FingerprintRule{}, uint(id)).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "删除规则失败",
			"error":   err.Error(),
		})
		return
	}

	// 🔥 使用热更新机制（毫秒级删除）
	if h.Engine.SmartIndex != nil {
		h.Engine.SmartIndex.RemoveRule(uint(id))
	}
	// 从内存中移除规则
	h.Engine.CacheMutex.Lock()
	newRules := make([]*models.FingerprintRule, 0, len(h.Engine.Rules))
	for _, rule := range h.Engine.Rules {
		if rule.ID != uint(id) {
			newRules = append(newRules, rule)
		}
	}
	h.Engine.Rules = newRules
	delete(h.Engine.ParsedRulesCache, uint(id))
	h.Engine.CacheMutex.Unlock()
	fmt.Printf("✅ 规则 ID=%d 已从内存中删除\n", id)

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "删除规则成功",
	})
}

// scheduleReload 智能安排重载，避免频繁重载
func (h *FingerprintAPIHandler) scheduleReload() {
	h.reloadMu.Lock()
	defer h.reloadMu.Unlock()

	if h.reloadScheduled || time.Since(h.lastReload) < 5*time.Second {
		fmt.Printf("⏭️ 跳过重载：已安排(%v) 或过于频繁(距离上次%v)\n", h.reloadScheduled, time.Since(h.lastReload))
		return
	}

	h.reloadScheduled = true

	go func() {
		time.Sleep(3 * time.Second)

		fmt.Printf("🔄 开始执行智能重载指纹规则...\n")
		reloadStart := time.Now()

		if err := h.Engine.LoadRules(); err != nil {
			fmt.Printf("❌ 智能重载规则失败: %v\n", err)
		} else {
			fmt.Printf("✅ 智能重载规则完成，耗时: %v\n", time.Since(reloadStart))
		}

		h.reloadMu.Lock()
		h.reloadScheduled = false
		h.lastReload = time.Now()
		h.reloadMu.Unlock()
	}()
}

// ==== JSON处理增强函数 ====

// validateRulesFormat 验证规则格式（增强版，处理转义字符）
func validateRulesFormat(rulesStr string) error {
	if rulesStr == "" {
		return nil
	}

	_, err := parseRulesJSONSafe(rulesStr)
	return err
}

// parseRulesJSONSafe 安全解析指纹规则JSON，处理转义字符问题（带调试输出）
func parseRulesJSONSafe(rulesStr string) ([]map[string]interface{}, error) {
	// 预处理：修复常见的转义字符问题
	processedRules := preprocessRulesJSON(rulesStr)

	// 尝试解析为对象数组
	var ruleData []map[string]interface{}
	if err := json.Unmarshal([]byte(processedRules), &ruleData); err != nil {
		// 尝试解析为包装对象格式
		var wrappedRules struct {
			Rules []map[string]interface{} `json:"rules"`
		}
		if err2 := json.Unmarshal([]byte(processedRules), &wrappedRules); err2 != nil {
			// 尝试解析为单个规则对象
			var singleRule map[string]interface{}
			if err3 := json.Unmarshal([]byte(processedRules), &singleRule); err3 != nil {
				return nil, fmt.Errorf("JSON解析失败: %v", err)
			}
			return []map[string]interface{}{singleRule}, nil
		}
		return wrappedRules.Rules, nil
	}
	return ruleData, nil
}

// parseRulesJSONSilent 静默版本的JSON解析（不输出调试信息）
func parseRulesJSONSilent(rulesStr string) ([]map[string]interface{}, error) {
	// 预处理：修复常见的转义字符问题（静默版本）
	processedRules := preprocessRulesJSONSilent(rulesStr)

	// 尝试解析为对象数组
	var ruleData []map[string]interface{}
	if err := json.Unmarshal([]byte(processedRules), &ruleData); err != nil {
		// 尝试解析为包装对象格式
		var wrappedRules struct {
			Rules []map[string]interface{} `json:"rules"`
		}
		if err2 := json.Unmarshal([]byte(processedRules), &wrappedRules); err2 != nil {
			// 尝试解析为单个规则对象
			var singleRule map[string]interface{}
			if err3 := json.Unmarshal([]byte(processedRules), &singleRule); err3 != nil {
				return nil, err
			}
			return []map[string]interface{}{singleRule}, nil
		}
		return wrappedRules.Rules, nil
	}
	return ruleData, nil
}

// preprocessRulesJSON 预处理JSON字符串，修复常见的转义问题
func preprocessRulesJSON(rulesStr string) string {
	// 移除前后空白
	rulesStr = strings.TrimSpace(rulesStr)

	// 如果字符串被额外包装了引号，去掉外层引号
	if strings.HasPrefix(rulesStr, "\"") && strings.HasSuffix(rulesStr, "\"") {
		rulesStr = rulesStr[1 : len(rulesStr)-1]
	}

	// 先尝试解析，如果成功就不需要修复
	var testObj interface{}
	if err := json.Unmarshal([]byte(rulesStr), &testObj); err == nil {
		return rulesStr
	} else {
		// 打印具体的JSON解析错误，帮助调试
		fmt.Printf("🔍 JSON解析失败: %v\n", err)
		fmt.Printf("🔍 原始JSON前200字符: %s\n", rulesStr[:minInt(len(rulesStr), 200)])
	}

	// JSON无效，尝试修复转义问题
	fmt.Printf("🔧 检测到无效JSON，尝试修复转义字符...\n")

	// 修复双重转义的引号 \"" -> "
	rulesStr = strings.ReplaceAll(rulesStr, "\\\"", "\"")

	// 修复其他常见转义字符
	rulesStr = strings.ReplaceAll(rulesStr, "\\\\", "\\")

	fmt.Printf("🔧 修复后的JSON: %s\n", rulesStr[:minInt(len(rulesStr), 200)])

	return rulesStr
}

// preprocessRulesJSONSilent 预处理JSON字符串，修复常见的转义问题（静默版本）
func preprocessRulesJSONSilent(rulesStr string) string {
	// 移除前后空白
	rulesStr = strings.TrimSpace(rulesStr)

	// 如果字符串被额外包装了引号，去掉外层引号
	if strings.HasPrefix(rulesStr, "\"") && strings.HasSuffix(rulesStr, "\"") {
		rulesStr = rulesStr[1 : len(rulesStr)-1]
	}

	// 先尝试解析，如果成功就不需要修复
	var testObj interface{}
	if json.Unmarshal([]byte(rulesStr), &testObj) == nil {
		return rulesStr
	}

	// JSON无效，静默修复转义问题（不输出日志）
	// 修复双重转义的引号 \"" -> "
	rulesStr = strings.ReplaceAll(rulesStr, "\\\"", "\"")

	// 修复其他常见转义字符
	rulesStr = strings.ReplaceAll(rulesStr, "\\\\", "\\")

	return rulesStr
}

// minInt 辅助函数
func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// calculateRuleContentSimilarity 计算规则内容相似度
func calculateRuleContentSimilarity(rules1, rules2 string) float64 {
	// 解析JSON规则内容
	var rule1Data, rule2Data []map[string]interface{}

	if json.Unmarshal([]byte(rules1), &rule1Data) != nil {
		return 0.0
	}
	if json.Unmarshal([]byte(rules2), &rule2Data) != nil {
		return 0.0
	}

	if len(rule1Data) == 0 || len(rule2Data) == 0 {
		return 0.0
	}

	// 提取关键字段进行比较
	extractKeyFields := func(ruleData []map[string]interface{}) []string {
		var fields []string
		for _, rule := range ruleData {
			if content, ok := rule["content"].(string); ok && content != "" {
				fields = append(fields, content)
			}
			if ruleType, ok := rule["type"].(string); ok && ruleType != "" {
				fields = append(fields, ruleType)
			}
			if method, ok := rule["method"].(string); ok && method != "" {
				fields = append(fields, method)
			}
		}
		return fields
	}

	fields1 := extractKeyFields(rule1Data)
	fields2 := extractKeyFields(rule2Data)

	if len(fields1) == 0 || len(fields2) == 0 {
		return 0.0
	}

	// 计算字段重叠度
	commonFields := 0
	for _, f1 := range fields1 {
		for _, f2 := range fields2 {
			if calculateStringSimilarity(f1, f2) >= 0.8 {
				commonFields++
				break
			}
		}
	}

	// 返回Jaccard相似度
	totalFields := len(fields1) + len(fields2) - commonFields
	if totalFields == 0 {
		return 0.0
	}

	return float64(commonFields) / float64(totalFields)
}

// smartMergeWithPreDetectedData 使用预检测数据进行智能合并
func (h *FingerprintAPIHandler) smartMergeWithPreDetectedData(c *gin.Context, duplicates []map[string]interface{}, start time.Time) {
	// 提取所有相关的规则ID
	allRuleIds := make(map[uint]bool)

	// 🔥 支持两种数据格式：
	// 格式1: []map[string]interface{} 其中每个元素有 "ids" 字段（导入流程）
	// 格式2: map[string][]uint 转换后的格式（主页去重检测）

	for _, duplicate := range duplicates {
		// 尝试格式1：{"ids": [1, 2, 3], ...}
		if ids, ok := duplicate["ids"].([]interface{}); ok {
			for _, idInterface := range ids {
				if id, ok := idInterface.(float64); ok {
					allRuleIds[uint(id)] = true
				}
			}
		}

		// 🔥 尝试格式2：{"group_key": [1, 2, 3], ...}
		// 这是从 DetectDuplicateRules 返回的格式
		for key, value := range duplicate {
			if key == "ids" {
				continue // 已经处理过了
			}

			// 尝试解析为 []interface{} (JSON反序列化的数组格式)
			if idArray, ok := value.([]interface{}); ok {
				for _, idInterface := range idArray {
					if id, ok := idInterface.(float64); ok {
						allRuleIds[uint(id)] = true
					}
				}
			}

			// 尝试解析为 []float64
			if idArray, ok := value.([]float64); ok {
				for _, id := range idArray {
					allRuleIds[uint(id)] = true
				}
			}
		}
	}

	if len(allRuleIds) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "未找到有效的重复规则ID",
		})
		return
	}

	// 只查询相关的规则，而不是全部规则
	ruleIdList := make([]uint, 0, len(allRuleIds))
	for id := range allRuleIds {
		ruleIdList = append(ruleIdList, id)
	}

	var rules []models.FingerprintRule
	if err := h.DB.Select("id, name, rules, priority, category, author, description").
		Where("id IN ?", ruleIdList).Find(&rules).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "获取相关规则失败",
			"error":   err.Error(),
		})
		return
	}

	fmt.Printf("🎯 只需处理 %d 条相关规则（而非全部24054条）\n", len(rules))

	// 构建ID到规则的映射
	idToRule := make(map[uint]*models.FingerprintRule)
	for i := range rules {
		idToRule[rules[i].ID] = &rules[i]
	}

	// 使用Union-Find构建连通分量
	uf := NewUnionFind(len(rules))
	idToIndex := make(map[uint]int)
	indexToRule := make(map[int]*models.FingerprintRule)

	for i, rule := range rules {
		idToIndex[rule.ID] = i
		indexToRule[i] = &rules[i]
	}

	// 根据预检测数据构建连通关系
	for _, duplicate := range duplicates {
		if ids, ok := duplicate["ids"].([]interface{}); ok && len(ids) >= 2 {
			// 将同组内的所有ID连接起来
			firstId := uint(ids[0].(float64))
			firstIndex, exists := idToIndex[firstId]
			if !exists {
				continue
			}

			for j := 1; j < len(ids); j++ {
				currentId := uint(ids[j].(float64))
				currentIndex, exists := idToIndex[currentId]
				if exists {
					uf.Union(firstIndex, currentIndex)
				}
			}
		}
	}

	// 按连通分量分组并合并
	groups := make(map[int][]int)
	for i := 0; i < len(rules); i++ {
		root := uf.Find(i)
		groups[root] = append(groups[root], i)
	}

	merged := 0
	deleted := 0

	// 只处理有多个成员的组
	for _, group := range groups {
		if len(group) <= 1 {
			continue
		}

		merged++

		// 选择优先级最高、名称最短的作为保留规则
		keepIndex := group[0]
		keepRule := indexToRule[keepIndex]

		for _, idx := range group[1:] {
			rule := indexToRule[idx]
			if rule.Priority > keepRule.Priority ||
				(rule.Priority == keepRule.Priority && len(rule.Name) < len(keepRule.Name)) {
				keepIndex = idx
				keepRule = rule
			}
		}

		// 合并其他规则到保留规则
		var mergedRules []map[string]interface{}
		if json.Unmarshal([]byte(keepRule.Rules), &mergedRules) != nil {
			mergedRules = []map[string]interface{}{}
		}

		// 🔥 记录保留规则的原始规则数量
		originalRulesCount := len(mergedRules)

		for _, idx := range group {
			if idx == keepIndex {
				continue
			}

			rule := indexToRule[idx]
			var ruleData []map[string]interface{}
			if json.Unmarshal([]byte(rule.Rules), &ruleData) == nil && len(ruleData) > 0 {
				mergedRules = append(mergedRules, ruleData...)
			} else {
				fmt.Printf("⚠️ 规则 %s (ID:%d) 解析失败，跳过合并\n", rule.Name, rule.ID)
			}
		}

		// 🔥 对合并后的子规则进行去重
		mergedRules = deduplicateSubRules(mergedRules)

		// 🔥 如果合并后规则为空，保留原始规则
		if len(mergedRules) == 0 && originalRulesCount == 0 {
			fmt.Printf("⚠️ 合并后规则为空，跳过更新\n")
		} else {
			// 更新保留规则
			if mergedRulesBytes, err := json.Marshal(mergedRules); err == nil {
				keepRule.Rules = string(mergedRulesBytes)
				h.DB.Save(keepRule)

				// 🔥 热更新保留的规则（因为内容已修改）
				if err := h.Engine.HotReloadSingleRule(keepRule.ID); err != nil {
					fmt.Printf("⚠️ 热更新保留规则失败: %v\n", err)
				}
			}
		}

		// 删除其他规则
		deletedIDs := make([]uint, 0)
		for _, idx := range group {
			if idx != keepIndex {
				rule := indexToRule[idx]
				h.DB.Delete(rule)
				deletedIDs = append(deletedIDs, rule.ID)
				deleted++
			}
		}

		// 🔥 热删除这些规则（批量）
		for _, ruleID := range deletedIDs {
			if h.Engine.SmartIndex != nil {
				h.Engine.SmartIndex.RemoveRule(ruleID)
			}
			h.Engine.CacheMutex.Lock()
			newRules := make([]*models.FingerprintRule, 0, len(h.Engine.Rules))
			for _, rule := range h.Engine.Rules {
				if rule.ID != ruleID {
					newRules = append(newRules, rule)
				}
			}
			h.Engine.Rules = newRules
			delete(h.Engine.ParsedRulesCache, ruleID)
			h.Engine.CacheMutex.Unlock()
		}
		fmt.Printf("🔥 已热删除 %d 条重复规则\n", len(deletedIDs))
	}

	duration := time.Since(start)
	fmt.Printf("🎉 高效合并完成: 处理了 %d 组重复，删除了 %d 条规则，耗时 %v\n", merged, deleted, duration)

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": fmt.Sprintf("智能合并完成，处理了 %d 组重复，删除了 %d 条规则", merged, deleted),
		"data": gin.H{
			"merged_groups":   merged,
			"deleted_rules":   deleted,
			"processing_time": duration.String(),
			"rules_processed": len(rules),
			"efficiency_gain": fmt.Sprintf("%.1f%%", (1-float64(len(rules))/24054.0)*100),
		},
	})
}

// DetectDuplicateRules 检测重复规则（主页用，高性能版本）
func (h *FingerprintAPIHandler) DetectDuplicateRules(c *gin.Context) {
	fmt.Printf("🚀 开始检测重复规则...\n")
	start := time.Now()

	// 批量加载所有规则，只加载必要字段
	var rules []models.FingerprintRule
	if err := h.DB.Select("id, name, rules").Find(&rules).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "获取规则失败",
			"error":   err.Error(),
		})
		return
	}

	fmt.Printf("📊 数据库中现有规则数: %d\n", len(rules))

	// 三阶段检测策略
	duplicateGroups := make(map[string][]uint)
	processedPairs := make(map[string]bool)

	// 第一阶段：完全重复检测
	fmt.Printf("🔄 检测现有规则之间的重复...\n")
	nameGroups := make(map[string][]uint)
	for _, rule := range rules {
		nameGroups[rule.Name] = append(nameGroups[rule.Name], rule.ID)
	}

	exactDuplicates := 0
	for name, ids := range nameGroups {
		if len(ids) > 1 {
			duplicateGroups[fmt.Sprintf("exact_%s", name)] = ids
			exactDuplicates++
		}
	}

	// 第二阶段：名称相似度检测（>=95%）
	fmt.Printf("🔍 开始名称相似度检测...\n")
	similarityThreshold := 0.95

	for i, rule1 := range rules {
		for j, rule2 := range rules {
			if i >= j {
				continue
			}

			pairKey := fmt.Sprintf("%d_%d", rule1.ID, rule2.ID)
			if processedPairs[pairKey] {
				continue
			}

			// 计算名称相似度
			similarity := calculateStringSimilarity(rule1.Name, rule2.Name)
			if similarity >= similarityThreshold {
				groupKey := fmt.Sprintf("similar_%d_%d", rule1.ID, rule2.ID)
				duplicateGroups[groupKey] = []uint{rule1.ID, rule2.ID}
				processedPairs[pairKey] = true
			}
		}
	}

	// 第三阶段：智能内容合并检测（采样策略）
	fmt.Printf("🧠 开始智能内容检测...\n")
	contentSimilarThreshold := 0.90
	maxSampleSize := 1000 // 如果规则太多，采样检测

	sampleRules := rules
	if len(rules) > maxSampleSize {
		fmt.Printf("⚡ 规则数量较多(%d)，采用采样检测策略\n", len(rules))
		// 随机采样或按优先级采样
		sort.Slice(rules, func(i, j int) bool {
			return rules[i].ID < rules[j].ID // 按ID排序，取前N个
		})
		sampleRules = rules[:maxSampleSize]
	}

	for i, rule1 := range sampleRules {
		for j, rule2 := range sampleRules {
			if i >= j {
				continue
			}

			pairKey := fmt.Sprintf("%d_%d", rule1.ID, rule2.ID)
			if processedPairs[pairKey] {
				continue
			}

			// 计算规则内容相似度
			contentSimilarity := calculateRuleSimilarity(rule1.Rules, rule2.Rules)
			if contentSimilarity >= contentSimilarThreshold {
				groupKey := fmt.Sprintf("content_%d_%d", rule1.ID, rule2.ID)
				duplicateGroups[groupKey] = []uint{rule1.ID, rule2.ID}
				processedPairs[pairKey] = true
			}
		}
	}

	duration := time.Since(start)
	fmt.Printf("✅ 重复检测完成，耗时: %v，发现 %d 组重复\n", duration, len(duplicateGroups))

	// 超时保护
	if duration > 30*time.Second {
		c.JSON(http.StatusRequestTimeout, gin.H{
			"success": false,
			"message": "检测超时，请稍后重试",
			"data": gin.H{
				"found":    len(duplicateGroups),
				"duration": duration.String(),
			},
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": fmt.Sprintf("检测完成，发现 %d 组重复规则", len(duplicateGroups)),
		"data": gin.H{
			"duplicates":       duplicateGroups,
			"total_groups":     len(duplicateGroups),
			"exact_duplicates": exactDuplicates,
			"processing_time":  duration.String(),
		},
	})
}

// 全局锁，防止并发执行去重检测
var duplicateDetectionMutex sync.Mutex
var isDetecting bool

// CheckDuplicatesWithProgress SSE版本的重复检测（实时进度）
func (h *FingerprintAPIHandler) CheckDuplicatesWithProgress(c *gin.Context) {
	// 🔥 最优先：立即设置CORS头，在任何其他操作之前
	// 🔥 不要在这里设置CORS头，会覆盖全局中间件的设置
	// CORS头已在全局中间件中统一设置（routes.go）

	// 检查是否已有检测在进行
	duplicateDetectionMutex.Lock()
	if isDetecting {
		duplicateDetectionMutex.Unlock()
		// 设置SSE响应头
		c.Writer.Header().Set("Content-Type", "text/event-stream")
		c.Writer.Header().Set("Cache-Control", "no-cache")
		c.Writer.Header().Set("Connection", "keep-alive")
		c.Writer.Header().Set("X-Accel-Buffering", "no")
		c.Writer.WriteHeader(http.StatusOK)
		c.Writer.WriteString("data: {\"type\":\"error\",\"progress\":\"0.0%\",\"message\":\"已有检测任务在进行中，请稍后重试\"}\n\n")
		if flusher, ok := c.Writer.(http.Flusher); ok {
			flusher.Flush()
		}
		return
	}
	isDetecting = true
	duplicateDetectionMutex.Unlock()

	// 确保函数结束时释放锁
	defer func() {
		duplicateDetectionMutex.Lock()
		isDetecting = false
		duplicateDetectionMutex.Unlock()
		fmt.Printf("✅ SSE去重检测任务结束\n")
	}()

	fmt.Printf("🚀 开始SSE去重检测...\n")

	// 设置SSE响应头
	c.Writer.Header().Set("Content-Type", "text/event-stream")
	c.Writer.Header().Set("Cache-Control", "no-cache")
	c.Writer.Header().Set("Connection", "keep-alive")
	c.Writer.Header().Set("X-Accel-Buffering", "no") // 禁用nginx缓冲

	// 立即写入状态码，提交响应头
	c.Writer.WriteHeader(http.StatusOK)

	// 立即发送一个初始消息，确认连接建立
	c.Writer.WriteString("data: {\"type\":\"connected\",\"progress\":\"0.0%\",\"message\":\"连接已建立\"}\n\n")

	flusher, ok := c.Writer.(http.Flusher)
	if !ok {
		c.Writer.WriteString("data: {\"type\":\"error\",\"progress\":\"0.0%\",\"message\":\"SSE not supported\"}\n\n")
		return
	}

	// 立即刷新，确保客户端收到连接确认
	flusher.Flush()

	// 发送SSE数据的辅助函数
	sendSSE := func(eventType, progress, message string) {
		data := fmt.Sprintf("data: {\"type\":\"%s\",\"progress\":\"%s\",\"message\":\"%s\"}\n\n", eventType, progress, message)
		fmt.Printf("📡 发送SSE数据: %s - %s - %s\n", eventType, progress, message)
		c.Writer.WriteString(data)
		flusher.Flush()
	}

	// 发送SSE数据的辅助函数（带数据）
	sendSSEWithData := func(eventType, progress, message string, dataObj interface{}) {
		dataBytes, _ := json.Marshal(dataObj)
		data := fmt.Sprintf("data: {\"type\":\"%s\",\"progress\":\"%s\",\"message\":\"%s\",\"data\":%s}\n\n", eventType, progress, message, string(dataBytes))
		fmt.Printf("📡 发送SSE数据带数据: %s - %s - %s\n", eventType, progress, message)
		c.Writer.WriteString(data)
		flusher.Flush()
	}

	// 开始检测
	sendSSE("started", "0.0%", "开始检测重复规则...")

	// 加载所有规则
	var rules []models.FingerprintRule
	if err := h.DB.Select("id, name, rules").Find(&rules).Error; err != nil {
		sendSSE("error", "0.0%", "加载规则失败: "+err.Error())
		return
	}

	totalRules := len(rules)
	sendSSE("detecting", "10.0%", fmt.Sprintf("已加载 %d 条规则，开始检测...", totalRules))

	// 检测重复
	duplicateGroups := make(map[string][]uint)

	// 第一阶段：完全重复检测
	sendSSE("detecting", "20.0%", "检测完全重复规则...")
	nameGroups := make(map[string][]uint)
	for _, rule := range rules {
		nameGroups[rule.Name] = append(nameGroups[rule.Name], rule.ID)
	}

	exactDuplicateCount := 0
	for name, ids := range nameGroups {
		if len(ids) > 1 {
			// 只发送一次消息，不要为每个重复ID都发送
			sendSSE("found_duplicate", "-1.0%", fmt.Sprintf("发现完全重复: %s (%d条)", name, len(ids)))
			duplicateGroups[fmt.Sprintf("exact_%s", name)] = ids
			exactDuplicateCount++
		}
	}

	sendSSE("detecting", "60.0%", fmt.Sprintf("完全重复检测完成，发现 %d 组", exactDuplicateCount))

	// 第二阶段：智能相似度检测
	remainingRules := []models.FingerprintRule{}
	usedIds := make(map[uint]bool)
	for _, ids := range duplicateGroups {
		for _, id := range ids {
			usedIds[id] = true
		}
	}
	for _, rule := range rules {
		if !usedIds[rule.ID] {
			remainingRules = append(remainingRules, rule)
		}
	}

	sendSSE("detecting", "70.0%", fmt.Sprintf("开始智能相似度检测，待检测规则: %d 条", len(remainingRules)))

	// 智能分组策略：按名称前缀和长度分组，减少无效比较
	ruleGroups := make(map[string][]models.FingerprintRule)
	for _, rule := range remainingRules {
		// 生成分组键：前3个字符 + 长度区间
		prefix := ""
		if len(rule.Name) >= 3 {
			prefix = rule.Name[:3]
		} else {
			prefix = rule.Name
		}
		lengthGroup := (len(rule.Name) / 5) * 5 // 按5个字符长度分组
		groupKey := fmt.Sprintf("%s_%d", prefix, lengthGroup)
		ruleGroups[groupKey] = append(ruleGroups[groupKey], rule)
	}

	sendSSE("detecting", "75.0%", fmt.Sprintf("智能分组完成，共 %d 个组，平均每组 %.1f 条规则", len(ruleGroups), float64(len(remainingRules))/float64(len(ruleGroups))))

	// 超时控制 - 根据数据量动态调整
	timeoutDuration := 60 * time.Second
	if len(remainingRules) > 10000 {
		timeoutDuration = 120 * time.Second // 大数据集使用2分钟超时
	}
	timeout := time.After(timeoutDuration)
	done := make(chan bool)

	go func() {
		defer func() { done <- true }()

		processedGroups := 0
		totalComparisons := 0

		// 并行处理大组，串行处理小组
		var mutex sync.Mutex
		var wg sync.WaitGroup

		// 将组分为大组和小组
		largeGroups := [][]models.FingerprintRule{}
		smallGroups := [][]models.FingerprintRule{}

		for _, groupRules := range ruleGroups {
			if len(groupRules) >= 10 { // 大组：10条以上规则
				largeGroups = append(largeGroups, groupRules)
			} else if len(groupRules) >= 2 { // 小组：2-9条规则
				smallGroups = append(smallGroups, groupRules)
			}
		}

		// 并行处理大组（CPU密集型）
		workerCount := 4 // 4个并行工作线程
		if len(largeGroups) > 0 {
			groupChan := make(chan []models.FingerprintRule, len(largeGroups))
			for _, group := range largeGroups {
				groupChan <- group
			}
			close(groupChan)

			for i := 0; i < workerCount && i < len(largeGroups); i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for groupRules := range groupChan {
						select {
						case <-timeout:
							return
						default:
						}

						// 组内比较
						for i, rule1 := range groupRules {
							for j, rule2 := range groupRules {
								if i >= j {
									continue
								}

								mutex.Lock()
								totalComparisons++
								mutex.Unlock()

								// 多层相似度检测
								nameSim := calculateStringSimilarity(rule1.Name, rule2.Name)
								if nameSim >= 0.85 {
									contentSim := calculateRuleContentSimilarity(rule1.Rules, rule2.Rules)
									overallSim := nameSim*0.7 + contentSim*0.3

									if overallSim >= 0.8 {
										mutex.Lock()
										groupKey := fmt.Sprintf("similar_%d_%d", rule1.ID, rule2.ID)
										duplicateGroups[groupKey] = []uint{rule1.ID, rule2.ID}
										mutex.Unlock()
									}
								}
							}
						}

						mutex.Lock()
						processedGroups++
						if processedGroups%20 == 0 {
							progress := float64(processedGroups) / float64(len(ruleGroups)) * 100
							sendSSE("detecting", fmt.Sprintf("%.1f%%", 75.0+progress*0.25),
								fmt.Sprintf("并行检测进度: %d/%d 组 (比较: %d)", processedGroups, len(ruleGroups), totalComparisons))
						}
						mutex.Unlock()
					}
				}()
			}
			wg.Wait()
		}

		// 串行处理小组（避免过度并行化的开销）
		for _, groupRules := range smallGroups {
			select {
			case <-timeout:
				fmt.Printf("⏰ 检测超时，已处理 %d/%d 组\n", processedGroups, len(ruleGroups))
				return
			default:
			}

			for i, rule1 := range groupRules {
				for j, rule2 := range groupRules {
					if i >= j {
						continue
					}

					totalComparisons++
					nameSim := calculateStringSimilarity(rule1.Name, rule2.Name)
					if nameSim >= 0.85 {
						contentSim := calculateRuleContentSimilarity(rule1.Rules, rule2.Rules)
						overallSim := nameSim*0.7 + contentSim*0.3

						if overallSim >= 0.8 {
							groupKey := fmt.Sprintf("similar_%d_%d", rule1.ID, rule2.ID)
							duplicateGroups[groupKey] = []uint{rule1.ID, rule2.ID}
						}
					}
				}
			}

			processedGroups++
			if processedGroups%50 == 0 {
				progress := float64(processedGroups) / float64(len(ruleGroups)) * 100
				sendSSE("detecting", fmt.Sprintf("%.1f%%", 75.0+progress*0.25),
					fmt.Sprintf("智能检测进度: %d/%d 组 (比较: %d)", processedGroups, len(ruleGroups), totalComparisons))
			}
		}

		fmt.Printf("🎯 智能检测完成，总比较次数: %d (相比全量比较节省了 %.1f%%)\n",
			totalComparisons, (1-float64(totalComparisons)/float64(len(remainingRules)*len(remainingRules)/2))*100)
	}()

	select {
	case <-done:
		// 构造重复规则数据
		duplicateList := []map[string]interface{}{}
		for groupKey, ids := range duplicateGroups {
			group := map[string]interface{}{
				"key":   groupKey,
				"count": len(ids),
				"ids":   ids,
			}
			duplicateList = append(duplicateList, group)
		}

		// 发送完成消息并包含数据
		completeData := map[string]interface{}{
			"duplicates": duplicateList,
			"total":      len(duplicateGroups),
		}
		sendSSEWithData("completed", "100.0%", fmt.Sprintf("检测完成，共发现 %d 组重复规则", len(duplicateGroups)), completeData)
	case <-timeout:
		sendSSE("error", "0.0%", "检测超时，请稍后重试")
		return
	}

	fmt.Printf("✅ SSE去重检测完成，发现 %d 组重复\n", len(duplicateGroups))
}

// CheckDuplicates 导入流程用的重复检测
func (h *FingerprintAPIHandler) CheckDuplicates(c *gin.Context) {
	var req struct {
		Rules []map[string]interface{} `json:"rules" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "参数错误",
			"error":   err.Error(),
		})
		return
	}

	fmt.Printf("🔍 开始检测导入规则的重复性，待检测: %d 条\n", len(req.Rules))

	// 获取现有规则
	var existingRules []models.FingerprintRule
	if err := h.DB.Select("id, name, rules").Find(&existingRules).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "获取现有规则失败",
			"error":   err.Error(),
		})
		return
	}

	fmt.Printf("📊 现有规则数量: %d，预计比较次数: %d\n", len(existingRules), len(req.Rules)*len(existingRules))

	// 智能策略：直接建议使用主页面的高性能去重功能
	if len(req.Rules) > 1000 || len(req.Rules)*len(existingRules) > 10000000 {
		fmt.Printf("💡 智能策略：建议直接导入后使用主页面高性能去重功能\n")
		c.JSON(http.StatusOK, gin.H{
			"success": true,
			"message": "建议直接导入。导入后可使用主页面的高性能去重功能，效率更高且功能更完善。",
			"data": gin.H{
				"has_duplicates":  false,
				"duplicate_count": 0,
				"duplicates":      []map[string]interface{}{},
				"total_checked":   len(req.Rules),
				"smart_mode":      true,
				"recommendation":  "使用主页面去重功能",
			},
		})
		return
	}

	duplicates := []map[string]interface{}{}
	duplicateCount := 0
	processedCount := 0
	startTime := time.Now()

	// 超时控制：最多30秒
	timeout := 30 * time.Second

	for i, newRule := range req.Rules {
		processedCount++

		// 检查超时
		if time.Since(startTime) > timeout {
			fmt.Printf("⏰ 检测超时，已处理 %d/%d 条规则\n", processedCount, len(req.Rules))
			c.JSON(http.StatusOK, gin.H{
				"success": true,
				"message": fmt.Sprintf("检测超时，已处理 %d/%d 条规则，发现 %d 个重复。建议直接导入后使用主页面去重功能。", processedCount, len(req.Rules), duplicateCount),
				"data": gin.H{
					"has_duplicates":  duplicateCount > 0,
					"duplicate_count": duplicateCount,
					"duplicates":      duplicates,
					"total_checked":   processedCount,
					"timeout":         true,
				},
			})
			return
		}

		if processedCount%100 == 0 {
			elapsed := time.Since(startTime)
			fmt.Printf("📈 检测进度: %d/%d (%.1f%%), 耗时: %v, 发现重复: %d\n", processedCount, len(req.Rules), float64(processedCount)/float64(len(req.Rules))*100, elapsed, duplicateCount)
		}

		newName, _ := newRule["name"].(string)

		// 安全处理规则内容
		var newRulesStr string
		if rulesField, exists := newRule["rules"]; exists {
			if rulesStr, ok := rulesField.(string); ok {
				// 如果已经是字符串，直接使用
				newRulesStr = rulesStr
			} else {
				// 如果是对象，序列化为JSON
				newRulesData, err := json.Marshal(rulesField)
				if err != nil {
					fmt.Printf("⚠️ 序列化新规则失败 %d: %v\n", i, err)
					continue
				}
				newRulesStr = string(newRulesData)
			}
		}

		for _, existingRule := range existingRules {
			// 检查名称相似度
			nameSimilarity := calculateStringSimilarity(newName, existingRule.Name)
			if nameSimilarity >= 0.90 {
				duplicates = append(duplicates, map[string]interface{}{
					"new_index":     i,
					"new_name":      newName,
					"existing_id":   existingRule.ID,
					"existing_name": existingRule.Name,
					"similarity":    nameSimilarity,
					"type":          "name_similar",
				})
				duplicateCount++
				break
			}

			// 检查规则内容相似度
			if newRulesStr != "" {
				ruleSimilarity := calculateRuleSimilarity(newRulesStr, existingRule.Rules)
				if ruleSimilarity >= 0.95 {
					duplicates = append(duplicates, map[string]interface{}{
						"new_index":     i,
						"new_name":      newName,
						"existing_id":   existingRule.ID,
						"existing_name": existingRule.Name,
						"similarity":    ruleSimilarity,
						"type":          "content_similar",
					})
					duplicateCount++
					break
				}
			}
		}
	}

	fmt.Printf("✅ 导入重复检测完成，发现 %d 个重复\n", duplicateCount)

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": fmt.Sprintf("检测完成，发现 %d 个重复", duplicateCount),
		"data": gin.H{
			"has_duplicates":  duplicateCount > 0,
			"duplicate_count": duplicateCount,
			"duplicates":      duplicates,
			"total_checked":   len(req.Rules),
		},
	})
}

// SmartMerge 智能合并重复规则（高性能版本，使用Union-Find）
func (h *FingerprintAPIHandler) SmartMerge(c *gin.Context) {
	fmt.Printf("🧠 开始高性能智能合并重复规则...\n")
	start := time.Now()

	// 🔥 解析请求体，支持多种格式
	var req struct {
		Duplicates interface{}              `json:"duplicates,omitempty"`
		Rules      []map[string]interface{} `json:"rules,omitempty"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		// 如果解析失败，按原逻辑处理（向后兼容）
		fmt.Printf("⚠️ 未获取到预检测数据，将重新分析所有规则: %v\n", err)
	}

	// 🔥 转换 duplicates 格式
	var duplicatesArray []map[string]interface{}

	// 格式1：数组格式（导入流程）
	if duplicatesArr, ok := req.Duplicates.([]interface{}); ok {
		for _, item := range duplicatesArr {
			if dup, ok := item.(map[string]interface{}); ok {
				duplicatesArray = append(duplicatesArray, dup)
			}
		}
		fmt.Printf("📊 解析到数组格式的重复数据，共 %d 项\n", len(duplicatesArray))
	}

	// 格式2：对象格式（主页去重检测）
	if duplicatesMap, ok := req.Duplicates.(map[string]interface{}); ok {
		fmt.Printf("📊 解析到对象格式的重复数据，开始转换...\n")
		for groupKey, ids := range duplicatesMap {
			duplicatesArray = append(duplicatesArray, map[string]interface{}{
				"group_key": groupKey,
				"ids":       ids,
			})
		}
		fmt.Printf("📊 转换后共 %d 组重复规则\n", len(duplicatesArray))
	}

	// 如果有预检测的重复数据，直接使用
	if len(duplicatesArray) > 0 {
		fmt.Printf("🎯 使用预检测数据，共 %d 组重复规则，跳过重复分析\n", len(duplicatesArray))
		h.smartMergeWithPreDetectedData(c, duplicatesArray, start)
		return
	}

	// 否则执行完整检测（向后兼容）
	fmt.Printf("📊 未获取到预检测数据，开始完整分析...\n")
	var rules []models.FingerprintRule
	if err := h.DB.Select("id, name, rules, priority, category, author, description").Find(&rules).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "获取规则失败",
			"error":   err.Error(),
		})
		return
	}

	fmt.Printf("📊 开始分析 %d 条规则的重复关系...\n", len(rules))

	// 使用Union-Find算法构建连通分量
	uf := NewUnionFind(len(rules))
	idToIndex := make(map[uint]int)
	indexToRule := make(map[int]*models.FingerprintRule)

	// 建立ID到索引的映射
	for i, rule := range rules {
		idToIndex[rule.ID] = i
		indexToRule[i] = &rules[i]
	}

	// 检测并连接相似规则
	for i, rule1 := range rules {
		for j, rule2 := range rules {
			if i >= j {
				continue
			}

			// 名称相似度检测
			nameSimilarity := calculateStringSimilarity(rule1.Name, rule2.Name)
			if nameSimilarity >= 0.95 {
				uf.Union(i, j)
				continue
			}

			// 内容相似度检测
			contentSimilarity := calculateRuleSimilarity(rule1.Rules, rule2.Rules)
			if contentSimilarity >= 0.90 {
				uf.Union(i, j)
			}
		}
	}

	// 收集所有连通分量
	componentGroups := make(map[int][]int)
	for i := 0; i < len(rules); i++ {
		root := uf.Find(i)
		componentGroups[root] = append(componentGroups[root], i)
	}

	// 处理需要合并的组（大小>1的连通分量）
	toDelete := []uint{}
	totalMerged := 0

	for _, group := range componentGroups {
		if len(group) <= 1 {
			continue // 跳过单独的规则
		}

		// 选择优先级最高的规则作为主规则
		masterIndex := group[0]
		masterRule := indexToRule[masterIndex]

		for _, idx := range group[1:] {
			if indexToRule[idx].Priority > masterRule.Priority {
				masterIndex = idx
				masterRule = indexToRule[masterIndex]
			}
		}

		// 合并其他规则的内容到主规则
		var allRules []map[string]interface{}
		for _, idx := range group {
			rule := indexToRule[idx]
			ruleData, err := parseRulesJSONSafe(rule.Rules)
			if err == nil && len(ruleData) > 0 {
				allRules = append(allRules, ruleData...)
			} else {
				// 🔥 解析失败时，尝试保留原始规则字符串
				fmt.Printf("⚠️ 规则 %s (ID:%d) 解析失败: %v, 原始内容: %s\n",
					rule.Name, rule.ID, err, rule.Rules[:minInt(len(rule.Rules), 200)])
			}
		}

		// 🔥 如果所有规则都解析失败，保留主规则的原始内容
		if len(allRules) == 0 {
			fmt.Printf("⚠️ 组内所有规则解析失败，跳过合并，保留主规则原始内容\n")
			// 只删除其他规则，不修改主规则
			for _, idx := range group {
				if idx != masterIndex {
					toDelete = append(toDelete, indexToRule[idx].ID)
				}
			}
			totalMerged++
			continue
		}

		// 去重并合并规则内容
		mergedRules := mergeAndDeduplicateRules(allRules)
		mergedRulesJSON, _ := json.Marshal(mergedRules)

		// 🔥 验证合并后的规则不为空
		if len(mergedRules) == 0 {
			fmt.Printf("⚠️ 合并后规则为空，跳过更新，保留主规则原始内容\n")
			for _, idx := range group {
				if idx != masterIndex {
					toDelete = append(toDelete, indexToRule[idx].ID)
				}
			}
			totalMerged++
			continue
		}

		// 更新主规则
		updateData := map[string]interface{}{
			"rules": string(mergedRulesJSON),
		}
		h.DB.Model(masterRule).Updates(updateData)

		// 🔥 热更新主规则（因为内容已修改）
		if err := h.Engine.HotReloadSingleRule(masterRule.ID); err != nil {
			fmt.Printf("⚠️ 热更新主规则失败: %v\n", err)
		}

		// 标记其他规则删除
		for _, idx := range group {
			if idx != masterIndex {
				toDelete = append(toDelete, indexToRule[idx].ID)
			}
		}

		totalMerged++
		fmt.Printf("✅ 成功合并组 %d，包含 %d 条规则\n", totalMerged, len(group))
	}

	// 批量删除重复规则
	if len(toDelete) > 0 {
		fmt.Printf("🗑️ 批量删除 %d 条重复规则...\n", len(toDelete))
		if err := h.DB.Delete(&models.FingerprintRule{}, toDelete).Error; err != nil {
			fmt.Printf("❌ 批量删除失败: %v\n", err)
		} else {
			fmt.Printf("✅ 批量删除完成\n")

			// 🔥 热删除这些规则
			for _, ruleID := range toDelete {
				if h.Engine.SmartIndex != nil {
					h.Engine.SmartIndex.RemoveRule(ruleID)
				}
				h.Engine.CacheMutex.Lock()
				newRules := make([]*models.FingerprintRule, 0, len(h.Engine.Rules))
				for _, rule := range h.Engine.Rules {
					if rule.ID != ruleID {
						newRules = append(newRules, rule)
					}
				}
				h.Engine.Rules = newRules
				delete(h.Engine.ParsedRulesCache, ruleID)
				h.Engine.CacheMutex.Unlock()
			}
			fmt.Printf("🔥 已热删除 %d 条重复规则\n", len(toDelete))
		}
	}

	duration := time.Since(start)
	fmt.Printf("🎉 高性能智能合并完成！耗时: %v，合并了 %d 组规则，删除了 %d 条重复\n",
		duration, totalMerged, len(toDelete))

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": fmt.Sprintf("智能合并完成，合并了 %d 组规则，删除了 %d 条重复", totalMerged, len(toDelete)),
		"data": gin.H{
			"merged_groups":   totalMerged,
			"deleted_rules":   len(toDelete),
			"processing_time": duration.String(),
		},
	})
}

// BatchImport 批量导入指纹规则
func (h *FingerprintAPIHandler) BatchImport(c *gin.Context) {
	var req struct {
		Rules []map[string]interface{} `json:"rules" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "参数错误",
			"error":   err.Error(),
		})
		return
	}

	fmt.Printf("📦 开始批量导入 %d 条指纹规则...\n", len(req.Rules))

	// 预处理所有规则，先验证再批量插入
	var validRules []models.FingerprintRule
	var errors []string

	fmt.Printf("🔍 开始预处理规则...\n")

	for i, ruleData := range req.Rules {
		// 构造指纹规则对象
		rule := models.FingerprintRule{
			Name:        getStringFromMap(ruleData, "name"),
			Category:    getStringFromMap(ruleData, "category"),
			Author:      getStringFromMap(ruleData, "author"),
			Description: getStringFromMap(ruleData, "description"),
			Priority:    getIntFromMap(ruleData, "priority", 1),
		}

		// 处理规则内容
		if rulesField, exists := ruleData["rules"]; exists {
			var rulesJSON string
			if str, ok := rulesField.(string); ok {
				// 如果前端传递的是字符串，直接使用（但预处理转义字符）
				rulesJSON = preprocessRulesJSONSilent(str) // 使用静默版本减少日志
			} else {
				// 如果前端传递的是对象/数组，序列化为JSON字符串
				rulesBytes, err := json.Marshal(rulesField)
				if err != nil {
					errors = append(errors, fmt.Sprintf("规则 %d: JSON序列化失败: %v", i+1, err))
					continue
				}
				rulesJSON = string(rulesBytes)
			}
			rule.Rules = rulesJSON
		}

		// 快速验证JSON格式（不使用复杂的validateRulesFormat）
		var testObj interface{}
		if json.Unmarshal([]byte(rule.Rules), &testObj) != nil {
			errors = append(errors, fmt.Sprintf("规则 %d: JSON格式无效", i+1))
			continue
		}

		validRules = append(validRules, rule)

		// 每处理1000条打印进度
		if (i+1)%1000 == 0 {
			fmt.Printf("📋 已处理 %d/%d 条规则\n", i+1, len(req.Rules))
		}
	}

	fmt.Printf("✅ 预处理完成，有效规则: %d/%d\n", len(validRules), len(req.Rules))

	// 使用事务进行批量插入，提高性能
	successCount := 0
	errorCount := len(req.Rules) - len(validRules)

	if len(validRules) > 0 {
		// 开始事务
		tx := h.DB.Begin()
		defer func() {
			if r := recover(); r != nil {
				tx.Rollback()
			}
		}()

		batchSize := 1000 // 增大批次，在事务中更安全
		fmt.Printf("🚀 开始事务批量插入，批次大小: %d\n", batchSize)

		for i := 0; i < len(validRules); i += batchSize {
			end := i + batchSize
			if end > len(validRules) {
				end = len(validRules)
			}

			batch := validRules[i:end]
			fmt.Printf("📦 插入第 %d-%d 条规则...\n", i+1, end)

			// 在事务中批量插入
			if err := tx.Create(&batch).Error; err != nil {
				fmt.Printf("⚠️ 批量插入失败: %v\n", err)
				tx.Rollback()

				// 回退到逐条插入（不使用事务）
				fmt.Printf("🔄 回退到逐条插入模式...\n")
				for j, rule := range validRules {
					if err := h.DB.Create(&rule).Error; err != nil {
						errorCount++
						errors = append(errors, fmt.Sprintf("规则 %d: 保存失败: %v", j+1, err))
					} else {
						successCount++
						if (j+1)%100 == 0 {
							fmt.Printf("📋 已插入 %d/%d 条规则\n", j+1, len(validRules))
						}
					}
				}
				goto skipTransaction
			} else {
				successCount += len(batch)
				fmt.Printf("✅ 事务中成功插入 %d 条规则\n", len(batch))
			}
		}

		// 提交事务
		if err := tx.Commit().Error; err != nil {
			fmt.Printf("❌ 事务提交失败: %v\n", err)
			tx.Rollback()
			errorCount = len(req.Rules)
			successCount = 0
		} else {
			fmt.Printf("🎉 事务提交成功，插入 %d 条规则\n", successCount)
		}

	skipTransaction:
	}

	// 🔥 批量热添加导入的规则
	if successCount > 0 {
		fmt.Printf("🔥 开始热添加 %d 条导入的规则...\n", successCount)
		hotAddCount := 0

		// 重新查询刚导入的规则（通过最近创建时间）
		var importedRules []models.FingerprintRule
		if err := h.DB.Where("created_at >= ?", time.Now().Add(-10*time.Second)).Find(&importedRules).Error; err == nil {
			for _, rule := range importedRules {
				if err := h.Engine.HotReloadSingleRule(rule.ID); err != nil {
					fmt.Printf("⚠️ 热添加规则 %d 失败: %v\n", rule.ID, err)
				} else {
					hotAddCount++
				}
			}
			fmt.Printf("✅ 成功热添加 %d 条规则\n", hotAddCount)
		} else {
			fmt.Printf("⚠️ 查询导入规则失败，回退到全量重载: %v\n", err)
			h.scheduleReload()
		}
	}

	fmt.Printf("✅ 批量导入完成：成功 %d 条，失败 %d 条\n", successCount, errorCount)

	c.JSON(http.StatusOK, gin.H{
		"success": errorCount == 0,
		"message": fmt.Sprintf("导入完成，成功: %d，失败: %d", successCount, errorCount),
		"data": gin.H{
			"success_count": successCount,
			"error_count":   errorCount,
			"errors":        errors,
			"total":         len(req.Rules),
		},
	})
}

// ==== 辅助函数 ====

// calculateStringSimilarity 计算字符串相似度（莱文施泰因距离）
func calculateStringSimilarity(s1, s2 string) float64 {
	if s1 == s2 {
		return 1.0
	}
	if len(s1) == 0 || len(s2) == 0 {
		return 0.0
	}

	// 莱文施泰因距离
	d := make([][]int, len(s1)+1)
	for i := range d {
		d[i] = make([]int, len(s2)+1)
	}

	for i := 1; i <= len(s1); i++ {
		d[i][0] = i
	}
	for j := 1; j <= len(s2); j++ {
		d[0][j] = j
	}

	for i := 1; i <= len(s1); i++ {
		for j := 1; j <= len(s2); j++ {
			cost := 0
			if s1[i-1] != s2[j-1] {
				cost = 1
			}
			d[i][j] = minInt(
				d[i-1][j]+1, // 删除
				minInt(
					d[i][j-1]+1,      // 插入
					d[i-1][j-1]+cost, // 替换
				),
			)
		}
	}

	maxLen := math.Max(float64(len(s1)), float64(len(s2)))
	return 1.0 - float64(d[len(s1)][len(s2)])/maxLen
}

// calculateRuleSimilarity 计算规则内容相似度
func calculateRuleSimilarity(rules1, rules2 string) float64 {
	if rules1 == rules2 {
		return 1.0
	}

	// 解析JSON并比较
	data1, err1 := parseRulesJSONSilent(rules1)
	data2, err2 := parseRulesJSONSilent(rules2)

	if err1 != nil || err2 != nil {
		// 如果解析失败，回退到字符串比较
		return calculateStringSimilarity(rules1, rules2)
	}

	// 简化的内容比较：比较关键字段
	keywords1 := extractKeywords(data1)
	keywords2 := extractKeywords(data2)

	return calculateJaccardSimilarity(keywords1, keywords2)
}

// extractKeywords 从规则中提取关键词
func extractKeywords(rules []map[string]interface{}) []string {
	keywords := []string{}
	for _, rule := range rules {
		if content, ok := rule["content"].(string); ok {
			keywords = append(keywords, content)
		}
		if method, ok := rule["method"].(string); ok {
			keywords = append(keywords, method)
		}
		if ruleType, ok := rule["type"].(string); ok {
			keywords = append(keywords, ruleType)
		}
	}
	return keywords
}

// calculateJaccardSimilarity 计算Jaccard相似度
func calculateJaccardSimilarity(set1, set2 []string) float64 {
	if len(set1) == 0 && len(set2) == 0 {
		return 1.0
	}

	// 转换为map进行去重
	map1 := make(map[string]bool)
	map2 := make(map[string]bool)

	for _, item := range set1 {
		map1[item] = true
	}
	for _, item := range set2 {
		map2[item] = true
	}

	// 计算交集
	intersection := 0
	for item := range map1 {
		if map2[item] {
			intersection++
		}
	}

	// 计算并集
	union := len(map1) + len(map2) - intersection

	if union == 0 {
		return 0.0
	}

	return float64(intersection) / float64(union)
}

// mergeAndDeduplicateRules 合并并去重规则（优化版：智能合并content）
func mergeAndDeduplicateRules(allRules []map[string]interface{}) []map[string]interface{} {
	if len(allRules) == 0 {
		return allRules
	}

	// 🔥 按 type+method+path+status_code 分组
	groups := make(map[string][]map[string]interface{})

	for _, rule := range allRules {
		groupKey := createGroupKey(rule)
		groups[groupKey] = append(groups[groupKey], rule)
	}

	fmt.Printf("🔍 规则分组完成: %d 条规则 → %d 个组\n", len(allRules), len(groups))

	// 🔥 每组内合并content
	merged := []map[string]interface{}{}

	for groupKey, group := range groups {
		if len(group) == 1 {
			// 单个规则,直接保留
			merged = append(merged, group[0])
			continue
		}

		// 🔥 多个规则,尝试合并content
		mergedRule, success := mergeGroupRules(group)
		if success {
			merged = append(merged, mergedRule)
			fmt.Printf("✅ 成功合并组 [%s]: %d 条规则 → 1 条\n", groupKey, len(group))
		} else {
			// 合并失败,保留原始规则
			merged = append(merged, group...)
			fmt.Printf("⚠️ 合并失败,保留原始规则 [%s]: %d 条\n", groupKey, len(group))
		}
	}

	fmt.Printf("🎯 合并完成: %d 条规则 → %d 条规则 (减少 %d 条)\n",
		len(allRules), len(merged), len(allRules)-len(merged))

	return merged
}

// createGroupKey 创建分组键（不包含content）
func createGroupKey(rule map[string]interface{}) string {
	ruleType, _ := rule["type"].(string)
	method, _ := rule["method"].(string)
	path, _ := rule["path"].(string)
	statusCode, _ := rule["status_code"].(string)

	// 使用\x00作为分隔符,避免与规则内容冲突
	return fmt.Sprintf("%s\x00%s\x00%s\x00%s",
		strings.ToLower(ruleType),
		strings.ToLower(method),
		strings.ToLower(path),
		statusCode)
}

// mergeGroupRules 合并同组内的规则
func mergeGroupRules(group []map[string]interface{}) (map[string]interface{}, bool) {
	if len(group) == 0 {
		return nil, false
	}

	// 🔥 检查所有content是否可以合并
	contents := []string{}
	for _, rule := range group {
		if content, ok := rule["content"].(string); ok && content != "" {
			contents = append(contents, content)
		}
	}

	if len(contents) == 0 {
		return group[0], true // 没有content,返回第一个
	}

	// 🔥 检查逻辑类型兼容性
	if !canMergeContents(contents) {
		return nil, false // 逻辑类型不兼容,不合并
	}

	// 🔥 合并content
	mergedContent := mergeMultipleContents(contents)

	// 🔥 验证合并结果
	if !validateMergedContent(mergedContent) {
		return nil, false // 验证失败,不合并
	}

	// 🔥 选择confidence最高的规则作为基础
	baseRule := group[0]
	maxConfidence := 0.0

	for _, rule := range group {
		if conf, ok := rule["confidence"].(float64); ok && conf > maxConfidence {
			maxConfidence = conf
			baseRule = rule
		}
	}

	// 🔥 创建合并后的规则
	mergedRule := make(map[string]interface{})
	for k, v := range baseRule {
		mergedRule[k] = v
	}
	mergedRule["content"] = mergedContent

	return mergedRule, true
}

// canMergeContents 检查多个content是否可以合并
func canMergeContents(contents []string) bool {
	if len(contents) <= 1 {
		return true
	}

	// 🔥 检查逻辑类型一致性
	hasAnd := false
	hasOr := false
	hasPlain := false

	for _, content := range contents {
		if strings.Contains(content, "&") {
			hasAnd = true
		} else if strings.Contains(content, "|") {
			hasOr = true
		} else {
			hasPlain = true
		}
	}

	// 🔥 不允许混合不同的逻辑类型
	mixedTypes := 0
	if hasAnd {
		mixedTypes++
	}
	if hasOr {
		mixedTypes++
	}
	if hasPlain {
		mixedTypes++
	}

	if mixedTypes > 1 {
		fmt.Printf("⚠️ 检测到混合逻辑类型: AND=%v, OR=%v, Plain=%v, 不合并\n", hasAnd, hasOr, hasPlain)
		return false
	}

	return true
}

// mergeMultipleContents 合并多个content
func mergeMultipleContents(contents []string) string {
	if len(contents) == 0 {
		return ""
	}
	if len(contents) == 1 {
		return contents[0]
	}

	// 🔥 检测逻辑类型
	separator := "|" // 默认OR
	if strings.Contains(contents[0], "&") {
		separator = "&" // AND逻辑
	}

	// 🔥 收集所有关键词并去重
	keywordMap := make(map[string]bool)

	for _, content := range contents {
		// 先提取并移除状态码
		cleanContent, _ := extractStatusCodeFromContent(content)

		// 分割关键词
		keywords := strings.Split(cleanContent, separator)
		for _, kw := range keywords {
			kw = strings.TrimSpace(kw)
			if kw == "" {
				continue
			}

			// 🔥 验证是否为有效关键词
			if !isValidKeyword(kw) {
				fmt.Printf("⚠️ 跳过无效关键词: %s\n", kw)
				continue
			}

			// 大小写不敏感去重
			kwLower := strings.ToLower(kw)
			keywordMap[kwLower] = true
		}
	}

	// 🔥 排序关键词
	keywords := make([]string, 0, len(keywordMap))
	for kw := range keywordMap {
		keywords = append(keywords, kw)
	}
	sort.Strings(keywords)

	// 🔥 重新组合
	return strings.Join(keywords, separator)
}

// validateMergedContent 验证合并后的content
func validateMergedContent(content string) bool {
	if content == "" {
		return false
	}

	// 🔥 检测分隔符
	separator := "|"
	if strings.Contains(content, "&") {
		separator = "&"
	}

	keywords := strings.Split(content, separator)

	// 🔥 1. 关键词数量限制
	if len(keywords) > 10 {
		fmt.Printf("⚠️ 关键词过多: %d > 10\n", len(keywords))
		return false
	}

	// 🔥 2. 总长度限制
	if len(content) > 500 {
		fmt.Printf("⚠️ content过长: %d > 500\n", len(content))
		return false
	}

	// 🔥 3. 检查包含关系(避免冗余)
	for i, kw1 := range keywords {
		kw1 = strings.TrimSpace(kw1)
		for j, kw2 := range keywords {
			if i == j {
				continue
			}
			kw2 = strings.TrimSpace(kw2)

			// 如果kw1包含kw2(且不相等),说明有冗余
			if len(kw1) > len(kw2) && strings.Contains(kw1, kw2) {
				fmt.Printf("⚠️ 检测到包含关系: '%s' 包含 '%s'\n", kw1, kw2)
				return false
			}
		}
	}

	return true
}

// extractStatusCodeFromContent 从content中提取并移除状态码
func extractStatusCodeFromContent(content string) (cleanContent string, statusCode string) {
	// 检测分隔符
	separator := "|"
	if strings.Contains(content, "&") {
		separator = "&"
	}

	parts := strings.Split(content, separator)
	validParts := []string{}

	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		// 🔥 检查是否是HTTP状态码
		if code, err := strconv.Atoi(part); err == nil && code >= 100 && code < 600 {
			statusCode = part
			fmt.Printf("🔍 从content中提取状态码: %s\n", part)
		} else {
			validParts = append(validParts, part)
		}
	}

	cleanContent = strings.Join(validParts, separator)
	return
}

// isValidKeyword 检查是否为有效关键词
func isValidKeyword(kw string) bool {
	kw = strings.TrimSpace(kw)

	// 🔥 1. 纯数字不是有效关键词(可能是版本号)
	if regexp.MustCompile(`^\d+$`).MatchString(kw) {
		return false
	}

	// 🔥 2. 太短的关键词(1-2个字符)可能是噪音
	if len(kw) < 3 {
		return false
	}

	// 🔥 3. 只包含特殊字符
	if regexp.MustCompile(`^[^a-zA-Z0-9]+$`).MatchString(kw) {
		return false
	}

	return true
}

// createRuleKey 创建规则的唯一键（已废弃,使用createGroupKey替代）
func createRuleKey(rule map[string]interface{}) string {
	content := ""
	method := ""
	ruleType := ""

	if c, ok := rule["content"].(string); ok {
		content = c
	}
	if m, ok := rule["method"].(string); ok {
		method = m
	}
	if t, ok := rule["type"].(string); ok {
		ruleType = t
	}

	return fmt.Sprintf("%s|%s|%s", content, method, ruleType)
}

// 获取map中的字符串值
func getStringFromMap(m map[string]interface{}, key string) string {
	if val, ok := m[key].(string); ok {
		return val
	}
	return ""
}

// 获取map中的布尔值
func getBoolFromMap(m map[string]interface{}, key string, defaultVal bool) bool {
	if val, ok := m[key].(bool); ok {
		return val
	}
	return defaultVal
}

// 获取map中的整数值
func getIntFromMap(m map[string]interface{}, key string, defaultVal int) int {
	if val, ok := m[key].(float64); ok {
		return int(val)
	}
	if val, ok := m[key].(int); ok {
		return val
	}
	return defaultVal
}

// Union-Find 数据结构
type UnionFind struct {
	parent []int
	rank   []int
}

func NewUnionFind(n int) *UnionFind {
	parent := make([]int, n)
	rank := make([]int, n)
	for i := 0; i < n; i++ {
		parent[i] = i
	}
	return &UnionFind{parent: parent, rank: rank}
}

func (uf *UnionFind) Find(x int) int {
	if uf.parent[x] != x {
		uf.parent[x] = uf.Find(uf.parent[x]) // 路径压缩
	}
	return uf.parent[x]
}

func (uf *UnionFind) Union(x, y int) {
	rootX := uf.Find(x)
	rootY := uf.Find(y)

	if rootX != rootY {
		// 按秩合并
		if uf.rank[rootX] < uf.rank[rootY] {
			uf.parent[rootX] = rootY
		} else if uf.rank[rootX] > uf.rank[rootY] {
			uf.parent[rootY] = rootX
		} else {
			uf.parent[rootY] = rootX
			uf.rank[rootX]++
		}
	}
}

// BatchDeleteFingerprintRules 批量删除指纹规则
func (h *FingerprintAPIHandler) BatchDeleteFingerprintRules(c *gin.Context) {
	var req struct {
		IDs []uint `json:"ids" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "参数错误",
			"error":   err.Error(),
		})
		return
	}

	if err := h.DB.Delete(&models.FingerprintRule{}, req.IDs).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "批量删除失败",
			"error":   err.Error(),
		})
		return
	}

	// 🔥 批量热删除规则
	fmt.Printf("🔥 开始热删除 %d 条规则...\n", len(req.IDs))
	for _, ruleID := range req.IDs {
		if h.Engine.SmartIndex != nil {
			h.Engine.SmartIndex.RemoveRule(ruleID)
		}
		h.Engine.CacheMutex.Lock()
		newRules := make([]*models.FingerprintRule, 0, len(h.Engine.Rules))
		for _, rule := range h.Engine.Rules {
			if rule.ID != ruleID {
				newRules = append(newRules, rule)
			}
		}
		h.Engine.Rules = newRules
		delete(h.Engine.ParsedRulesCache, ruleID)
		h.Engine.CacheMutex.Unlock()
	}
	fmt.Printf("✅ 成功热删除 %d 条规则\n", len(req.IDs))

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": fmt.Sprintf("成功删除 %d 条规则", len(req.IDs)),
	})
}

// BatchUpdateFingerprintRules 批量更新指纹规则
func (h *FingerprintAPIHandler) BatchUpdateFingerprintRules(c *gin.Context) {
	var req struct {
		IDs    []uint                 `json:"ids" binding:"required"`
		Update map[string]interface{} `json:"update" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "参数错误",
			"error":   err.Error(),
		})
		return
	}

	if err := h.DB.Model(&models.FingerprintRule{}).Where("id IN ?", req.IDs).Updates(req.Update).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "批量更新失败",
			"error":   err.Error(),
		})
		return
	}

	// 🔥 批量热更新规则
	fmt.Printf("🔥 开始热更新 %d 条规则...\n", len(req.IDs))
	successCount := 0
	for _, ruleID := range req.IDs {
		if err := h.Engine.HotReloadSingleRule(ruleID); err != nil {
			fmt.Printf("⚠️ 热更新规则 %d 失败: %v\n", ruleID, err)
		} else {
			successCount++
		}
	}
	fmt.Printf("✅ 成功热更新 %d/%d 条规则\n", successCount, len(req.IDs))

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": fmt.Sprintf("成功更新 %d 条规则", len(req.IDs)),
	})
}

// ClearAllFingerprintRules 清空所有指纹规则
func (h *FingerprintAPIHandler) ClearAllFingerprintRules(c *gin.Context) {
	// 确认操作
	confirm := c.Query("confirm")
	if confirm != "true" {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "需要确认参数 confirm=true",
		})
		return
	}

	// 获取当前总数
	var total int64
	h.DB.Model(&models.FingerprintRule{}).Count(&total)

	// 清空所有规则
	if err := h.DB.Where("1 = 1").Delete(&models.FingerprintRule{}).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "清空规则失败",
			"error":   err.Error(),
		})
		return
	}

	// 使用智能重载机制
	h.scheduleReload()

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": fmt.Sprintf("成功清空 %d 条规则", total),
	})
}

// MergeDuplicateRules 合并重复规则（兼容旧API）
func (h *FingerprintAPIHandler) MergeDuplicateRules(c *gin.Context) {
	// 直接调用新的SmartMerge方法
	h.SmartMerge(c)
}

// ExportFingerprintRules 导出指纹规则
func (h *FingerprintAPIHandler) ExportFingerprintRules(c *gin.Context) {
	category := c.Query("category")
	mode := c.Query("mode") // "full" 或 "clean"（默认clean）

	if mode == "" {
		mode = "clean"
	}

	query := h.DB.Model(&models.FingerprintRule{})

	// 过滤条件
	if category != "" {
		query = query.Where("category = ?", category)
	}

	var rules []models.FingerprintRule
	if err := query.Find(&rules).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "获取规则失败",
			"error":   err.Error(),
		})
		return
	}

	// 🔥 不再设置下载响应头，让前端控制下载
	// 前端会接收JSON数据并手动创建下载
	c.Header("Content-Type", "application/json")

	// 🔥 根据导出模式选择数据
	if mode == "clean" {
		// 精简模式：只导出核心字段，便于重新导入
		type CleanRule struct {
			Name        string `json:"名称"`
			Category    string `json:"分类"`
			Version     string `json:"版本"`
			Description string `json:"描述"`
			Author      string `json:"作者"`
			References  string `json:"参考链接"`
			Rules       string `json:"识别规则"`
		}

		var cleanRules []CleanRule
		for _, rule := range rules {
			cleanRules = append(cleanRules, CleanRule{
				Name:        rule.Name,
				Category:    rule.Category,
				Version:     rule.Version,
				Description: rule.Description,
				Author:      rule.Author,
				References:  rule.References,
				Rules:       rule.Rules,
			})
		}

		c.JSON(http.StatusOK, gin.H{
			"success":     true,
			"message":     "精简模式导出（可直接重新导入）",
			"data":        cleanRules,
			"total":       len(cleanRules),
			"mode":        "clean",
			"exported_at": time.Now().Format("2006-01-02 15:04:05"),
			"note":        "此文件可直接重新导入系统，时间戳和ID将自动生成",
		})
	} else {
		// 完整模式：包含所有字段（用于完整备份）
		c.JSON(http.StatusOK, gin.H{
			"success":     true,
			"message":     "完整模式导出（包含所有元数据）",
			"data":        rules,
			"total":       len(rules),
			"mode":        "full",
			"exported_at": time.Now().Format("2006-01-02 15:04:05"),
			"note":        "此文件包含完整数据，重新导入时系统会智能处理",
		})
	}
}

// TestFingerprintRule 测试指纹规则
func (h *FingerprintAPIHandler) TestFingerprintRule(c *gin.Context) {
	var req struct {
		URL   string                 `json:"url" binding:"required"`
		Rules map[string]interface{} `json:"rules" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "参数错误",
			"error":   err.Error(),
		})
		return
	}

	// 这里需要实现具体的测试逻辑
	// 暂时返回模拟结果
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "规则测试完成",
		"data": gin.H{
			"url":       req.URL,
			"matched":   false,
			"details":   "测试功能正在开发中",
			"test_time": time.Now(),
		},
	})
}

// GetFingerprintCategories 获取指纹分类列表
func (h *FingerprintAPIHandler) GetFingerprintCategories(c *gin.Context) {
	var categories []string
	if err := h.DB.Model(&models.FingerprintRule{}).
		Distinct("category").
		Where("category != '' AND category IS NOT NULL").
		Pluck("category", &categories).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "获取分类失败",
			"error":   err.Error(),
		})
		return
	}

	// 统计每个分类的规则数量
	categoryStats := make(map[string]int64)
	for _, category := range categories {
		var count int64
		h.DB.Model(&models.FingerprintRule{}).Where("category = ?", category).Count(&count)
		categoryStats[category] = count
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data": gin.H{
			"categories": categories,
			"stats":      categoryStats,
			"total":      len(categories),
		},
	})
}

// triggerAutoPOCScan 自动触发POC扫描
func (h *FingerprintAPIHandler) triggerAutoPOCScan(results []*models.FingerprintResult) {
	fmt.Printf("🚀 自动POC扫描已触发，共 %d 个站点\n", len(results))

	// 获取POC任务管理器（需要从routes.go传入或重新初始化）
	taskManager := h.getTaskManager()
	if taskManager == nil {
		fmt.Println("❌ POC任务管理器未初始化")
		return
	}

	// 为每个指纹结果提交POC扫描任务
	for _, result := range results {
		// 提取高置信度指纹
		var fingerprints []map[string]interface{}
		if err := json.Unmarshal([]byte(result.Fingerprints), &fingerprints); err != nil {
			fmt.Printf("❌ 解析指纹数据失败 [%s]: %v\n", result.URL, err)
			continue
		}

		// 过滤高置信度指纹（confidence >= 0.6）
		highConfidenceProducts := []string{}
		for _, fp := range fingerprints {
			if confidence, ok := fp["confidence"].(float64); ok && confidence >= 0.6 {
				if name, ok := fp["name"].(string); ok && name != "" {
					highConfidenceProducts = append(highConfidenceProducts, name)
				}
			}
		}

		if len(highConfidenceProducts) == 0 {
			fmt.Printf("⚠️ 站点无高置信度指纹，跳过 [%s]\n", result.URL)
			continue
		}

		// 🔥 查询相关POC（使用与手动查询相同的宽松匹配策略）
		var pocs []models.PocYaml
		query := h.DB.Model(&models.PocYaml{}).Where("1=0") // 初始化为false，后续用OR连接

		for _, product := range highConfidenceProducts {
			for _, term := range sortedPOCMatchTerms(product) {
				query = applyPOCMatchTermQuery(query, term)
			}
		}

		// 🔥 排除测试模板和示例模板
		query = query.Where("template_id NOT LIKE '%test%'").
			Where("template_id NOT LIKE '%example%'")

		// 按严重性排序
		query = query.Order("CASE WHEN severity = 'critical' THEN 1 WHEN severity = 'high' THEN 2 WHEN severity = 'medium' THEN 3 WHEN severity = 'low' THEN 4 ELSE 5 END, created_at DESC")

		if err := query.Select("id").Find(&pocs).Error; err != nil {
			fmt.Printf("❌ 查询POC失败 [%s]: %v\n", result.URL, err)
			continue
		}

		if len(pocs) == 0 {
			fmt.Printf("ℹ️ 未找到相关POC [%s]\n", result.URL)
			continue
		}

		// 提取POC ID
		pocIDs := make([]uint, len(pocs))
		for i, poc := range pocs {
			pocIDs[i] = poc.ID
		}

		// 🔥 去重：检查是否已有相同指纹结果的任务
		// 1. 检查进行中的任务（pending/running）
		var runningTask models.POCScanTask
		checkErr := h.DB.Where("(fingerprint_result_id = ? OR target = ?) AND status IN ('pending', 'running')", result.ID, result.URL).
			First(&runningTask).Error

		if checkErr == nil {
			// 任务已存在且正在进行中
			fmt.Printf("ℹ️ 跳过重复任务: [%s] (已存在运行中任务ID: %d, 状态: %s)\n", result.URL, runningTask.ID, runningTask.Status)
			continue
		} else if checkErr != gorm.ErrRecordNotFound {
			// 数据库查询错误（非"未找到"）
			fmt.Printf("❌ 查询现有任务失败 [%s]: %v\n", result.URL, checkErr)
			continue
		}

		// 2. 检查最近5分钟内完成/失败的相同任务（防止短时间内重复扫描）
		var recentTask models.POCScanTask
		fiveMinutesAgo := time.Now().Add(-5 * time.Minute)
		recentErr := h.DB.Where("(fingerprint_result_id = ? OR target = ?) AND status IN ('completed', 'failed') AND updated_at > ?",
			result.ID, result.URL, fiveMinutesAgo).
			Order("updated_at DESC").
			First(&recentTask).Error

		if recentErr == nil {
			// 找到最近5分钟内的任务
			timeSinceLastScan := time.Since(recentTask.UpdatedAt).Seconds()
			fmt.Printf("ℹ️ 跳过重复任务: [%s] (%.0f秒前刚完成扫描，任务ID: %d)\n", result.URL, timeSinceLastScan, recentTask.ID)
			continue
		}
		// 如果没有找到近期任务，继续创建新任务

		// 构建POC扫描任务
		pocIDsJSON, _ := json.Marshal(pocIDs)
		task := &models.POCScanTask{
			TaskName:            fmt.Sprintf("自动扫描 - %s", result.URL),
			Target:              result.URL,
			POCIDs:              string(pocIDsJSON),
			POCCount:            len(pocIDs), // 🔥 修复：设置POC数量
			SeverityFilter:      "",
			NucleiToolName:      "nuclei",
			FingerprintResultID: result.ID,
			UserID:              1, // TODO: 从JWT获取实际用户ID
		}

		// 提交异步扫描任务
		if err := taskManager.SubmitTask(task); err != nil {
			fmt.Printf("❌ 提交POC扫描任务失败 [%s]: %v\n", result.URL, err)
			continue
		}

		fmt.Printf("✅ 已提交POC扫描任务 [%s] - TaskID: %d, POCs: %d\n",
			result.URL, task.ID, len(pocIDs))
	}
}

// getTaskManager 获取POC任务管理器
func (h *FingerprintAPIHandler) getTaskManager() *POCTaskManager {
	return h.TaskManager
}

// normalizeProductName 标准化产品名称（大小写不敏感、去除特殊字符）
func normalizeProductName(product string) string {
	// 转小写
	normalized := strings.ToLower(strings.TrimSpace(product))

	// 移除常见的版本号和特殊后缀
	normalized = regexp.MustCompile(`\s+v?\d+(\.\d+)*`).ReplaceAllString(normalized, "")
	normalized = regexp.MustCompile(`\s*\(.*?\)`).ReplaceAllString(normalized, "")

	// 移除多余空格
	normalized = regexp.MustCompile(`\s+`).ReplaceAllString(normalized, " ")
	normalized = strings.TrimSpace(normalized)

	return normalized
}

// escapeRegexSpecialChars 转义正则表达式特殊字符
func escapeRegexSpecialChars(s string) string {
	specialChars := []string{".", "+", "*", "?", "^", "$", "(", ")", "[", "]", "{", "}", "|", "\\"}
	result := s
	for _, char := range specialChars {
		result = strings.ReplaceAll(result, char, "\\"+char)
	}
	return result
}

// 🔥 deduplicateSubRules 对子规则进行去重（优化版：使用智能合并逻辑）
// 根据 type + method + path + status_code 分组，合并content
func deduplicateSubRules(rules []map[string]interface{}) []map[string]interface{} {
	if len(rules) == 0 {
		return rules
	}

	fmt.Printf("🔍 开始子规则去重: %d 条规则\n", len(rules))

	// 🔥 使用新的智能合并逻辑
	result := mergeAndDeduplicateRules(rules)

	if len(result) < len(rules) {
		fmt.Printf("🔥 子规则去重完成: %d → %d (移除/合并 %d 条)\n", len(rules), len(result), len(rules)-len(result))
	} else {
		fmt.Printf("✅ 子规则无需去重: %d 条规则\n", len(rules))
	}

	return result
}
