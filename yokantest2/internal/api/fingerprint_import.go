package api

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"yokantest2/internal/fingerprint"
	"yokantest2/internal/models"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// ImportTask 导入任务结构
type ImportTask struct {
	ID             string     `json:"id"`
	Status         string     `json:"status"`   // pending, running, completed, failed
	Progress       int        `json:"progress"` // 0-100
	Message        string     `json:"message"`
	TotalRules     int        `json:"total_rules"`
	ProcessedRules int        `json:"processed_rules"`
	SuccessCount   int        `json:"success_count"`
	SkippedCount   int        `json:"skipped_count"`
	FailedCount    int        `json:"failed_count"`
	StartTime      time.Time  `json:"start_time"`
	EndTime        *time.Time `json:"end_time,omitempty"`
	Error          string     `json:"error,omitempty"`
}

// TaskManager 任务管理器
type TaskManager struct {
	tasks map[string]*ImportTask
	mutex sync.RWMutex
}

// NewTaskManager 创建新的任务管理器
func NewTaskManager() *TaskManager {
	return &TaskManager{
		tasks: make(map[string]*ImportTask),
	}
}

// CreateTask 创建新任务
func (tm *TaskManager) CreateTask(id string) *ImportTask {
	tm.mutex.Lock()
	defer tm.mutex.Unlock()

	task := &ImportTask{
		ID:        id,
		Status:    "pending",
		Progress:  0,
		Message:   "准备开始导入...",
		StartTime: time.Now(),
	}
	tm.tasks[id] = task
	return task
}

// GetTask 获取任务
func (tm *TaskManager) GetTask(id string) (*ImportTask, bool) {
	tm.mutex.RLock()
	defer tm.mutex.RUnlock()
	task, exists := tm.tasks[id]
	return task, exists
}

// UpdateTask 更新任务进度
func (tm *TaskManager) UpdateTask(id string, updateFn func(*ImportTask)) {
	tm.mutex.Lock()
	defer tm.mutex.Unlock()
	if task, exists := tm.tasks[id]; exists {
		updateFn(task)
	}
}

// CompleteTask 完成任务
func (tm *TaskManager) CompleteTask(id string, success bool, message string, err error) {
	tm.mutex.Lock()
	defer tm.mutex.Unlock()
	if task, exists := tm.tasks[id]; exists {
		if success {
			task.Status = "completed"
			task.Progress = 100
		} else {
			task.Status = "failed"
		}
		task.Message = message
		if err != nil {
			task.Error = err.Error()
		}
		now := time.Now()
		task.EndTime = &now
	}
}

// CleanupOldTasks 清理旧任务（保留最近1小时的任务）
func (tm *TaskManager) CleanupOldTasks() {
	tm.mutex.Lock()
	defer tm.mutex.Unlock()

	cutoff := time.Now().Add(-1 * time.Hour)
	for id, task := range tm.tasks {
		if task.EndTime != nil && task.EndTime.Before(cutoff) {
			delete(tm.tasks, id)
		}
	}
}

// 全局任务管理器
var taskManager = NewTaskManager()

// FingerprintImportHandler 指纹导入处理器
type FingerprintImportHandler struct {
	DB     *gorm.DB
	Parser *fingerprint.FingerprintParser
}

// NewFingerprintImportHandler 创建新的指纹导入处理器
func NewFingerprintImportHandler(db *gorm.DB) *FingerprintImportHandler {
	return &FingerprintImportHandler{
		DB:     db,
		Parser: fingerprint.NewFingerprintParser(),
	}
}

// ImportFingerprintFile 异步导入指纹文件
func (h *FingerprintImportHandler) ImportFingerprintFile(c *gin.Context) {
	// 清理旧任务
	taskManager.CleanupOldTasks()

	// 获取上传的文件
	file, err := c.FormFile("file")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "请选择要导入的指纹文件",
			"error":   err.Error(),
		})
		return
	}

	// 检查文件大小（限制10MB）
	if file.Size > 10*1024*1024 {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "文件大小不能超过10MB",
		})
		return
	}

	// 检查文件类型
	filename := strings.ToLower(file.Filename)
	if !strings.HasSuffix(filename, ".json") && 
	   !strings.HasSuffix(filename, ".yaml") && 
	   !strings.HasSuffix(filename, ".yml") {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "只支持JSON、YAML、YML格式的指纹文件",
		})
		return
	}

	// 读取文件内容
	fileContent, err := file.Open()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "读取文件失败",
			"error":   err.Error(),
		})
		return
	}
	defer fileContent.Close()

	content, err := io.ReadAll(fileContent)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "读取文件内容失败",
			"error":   err.Error(),
		})
		return
	}

	// 获取导入参数
	fileType := c.PostForm("type")
	if fileType == "" {
		// 根据文件扩展名自动判断类型
		filename := strings.ToLower(file.Filename)
		if strings.HasSuffix(filename, ".yaml") {
			fileType = ".yaml"
		} else if strings.HasSuffix(filename, ".yml") {
			fileType = ".yml"
		} else {
			fileType = "auto"
		}
	}
	skipDuplicates := c.PostForm("skip_duplicates") == "true"
	overwrite := c.PostForm("overwrite") == "true"
	smartMerge := c.PostForm("smart_merge") == "true"

	// 生成任务ID
	taskID := fmt.Sprintf("import_%d", time.Now().UnixNano())

	// 创建任务
	_ = taskManager.CreateTask(taskID)

	// 立即返回任务ID
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "导入任务已创建，正在后台处理",
		"data": gin.H{
			"task_id": taskID,
			"status":  "pending",
		},
	})

	// 在后台异步执行导入
	go h.executeImportTask(taskID, content, fileType, skipDuplicates, overwrite, smartMerge)
}

// GetImportProgress 获取导入进度
func (h *FingerprintImportHandler) GetImportProgress(c *gin.Context) {
	taskID := c.Param("taskId")
	if taskID == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "任务ID不能为空",
		})
		return
	}

	task, exists := taskManager.GetTask(taskID)
	if !exists {
		c.JSON(http.StatusNotFound, gin.H{
			"success": false,
			"message": "任务不存在或已过期",
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data":    task,
	})
}

// executeImportTask 执行导入任务
func (h *FingerprintImportHandler) executeImportTask(taskID string, content []byte, fileType string, skipDuplicates, overwrite, smartMerge bool) {
	// 更新任务状态为运行中
	taskManager.UpdateTask(taskID, func(task *ImportTask) {
		task.Status = "running"
		task.Message = "正在解析指纹文件..."
		task.Progress = 5
	})

	// 解析指纹文件
	rules, err := h.Parser.ParseFingerprints(content, fileType)
	if err != nil {
		taskManager.CompleteTask(taskID, false, "解析指纹文件失败", err)
		return
	}

	if len(rules) == 0 {
		taskManager.CompleteTask(taskID, false, "文件中没有找到有效的指纹规则", nil)
		return
	}

	// 更新总规则数
	taskManager.UpdateTask(taskID, func(task *ImportTask) {
		task.TotalRules = len(rules)
		task.Message = fmt.Sprintf("开始导入 %d 个指纹规则...", len(rules))
		task.Progress = 10
	})

	// 执行批量导入（带进度回调）
	importResult := h.batchImportRulesWithProgress(taskID, rules, skipDuplicates, overwrite, smartMerge)

	// 完成任务
	if importResult.Failed == 0 || importResult.Success > 0 {
		message := fmt.Sprintf("导入完成！成功: %d, 跳过: %d, 失败: %d",
			importResult.Success, importResult.Skipped, importResult.Failed)
		taskManager.CompleteTask(taskID, true, message, nil)
	} else {
		taskManager.CompleteTask(taskID, false, "导入失败", nil)
	}
}

// ImportDetail 导入详情
type ImportDetail struct {
	Name   string `json:"name"`
	Status string `json:"status"` // created, updated, merged, skipped, failed
	Reason string `json:"reason"`
}

// ImportResult 导入结果
type ImportResult struct {
	Total       int            `json:"total"`
	Success     int            `json:"success"`
	Skipped     int            `json:"skipped"`
	Failed      int            `json:"failed"`
	Errors      []string       `json:"errors"`
	ImportedIDs []uint         `json:"imported_ids"`
	Details     []ImportDetail `json:"details"`
}

// batchImportRules 批量导入规则
func (h *FingerprintImportHandler) batchImportRules(rules []models.FingerprintRule, skipDuplicates bool, overwrite bool, smartMerge bool) *ImportResult {
	result := &ImportResult{
		Total:       len(rules),
		Success:     0,
		Skipped:     0,
		Failed:      0,
		Errors:      []string{},
		ImportedIDs: []uint{},
		Details:     []ImportDetail{},
	}

	if len(rules) == 0 {
		return result
	}

	// 性能优化：批量查询现有规则，避免逐个查询
	var existingRules []models.FingerprintRule
	if err := h.DB.Find(&existingRules).Error; err != nil {
		result.Failed = len(rules)
		result.Errors = append(result.Errors, fmt.Sprintf("查询现有规则失败: %v", err))
		return result
	}

	// 创建现有规则的映射表（大小写不敏感）
	existingMap := make(map[string]*models.FingerprintRule)
	for i := range existingRules {
		lowerName := strings.ToLower(existingRules[i].Name)
		existingMap[lowerName] = &existingRules[i]
	}

	// 分类处理规则
	var toCreate []models.FingerprintRule
	var toUpdate []models.FingerprintRule
	var toMerge []struct {
		existing *models.FingerprintRule
		new      models.FingerprintRule
	}

	for _, rule := range rules {
		lowerName := strings.ToLower(rule.Name)
		existingRule, exists := existingMap[lowerName]

		if exists {
			// 已存在（保留数据库中的原名称格式）
			if skipDuplicates {
				result.Skipped++
				continue
			} else if overwrite {
				// 覆盖现有规则，但保留原名称格式
				rule.ID = existingRule.ID
				rule.Name = existingRule.Name // 保留数据库中的名称格式
				toUpdate = append(toUpdate, rule)
			} else if smartMerge {
				// 智能合并规则，保留数据库中的名称格式
				rule.Name = existingRule.Name // 保留数据库中的名称格式
				toMerge = append(toMerge, struct {
					existing *models.FingerprintRule
					new      models.FingerprintRule
				}{existingRule, rule})
			} else {
				// 重名处理：添加后缀（同样使用大小写不敏感检查）
				originalName := rule.Name
				for i := 1; i < 100; i++ {
					newName := fmt.Sprintf("%s_(%d)", originalName, i)
					lowerNewName := strings.ToLower(newName)
					if _, exists := existingMap[lowerNewName]; !exists {
						rule.Name = newName
						break
					}
				}
				toCreate = append(toCreate, rule)
			}
		} else {
			// 不存在，直接创建
			toCreate = append(toCreate, rule)
		}
	}

	// 批量创建新规则
	if len(toCreate) > 0 {
		// 使用批量插入，每次最多1000条
		batchSize := 1000
		for i := 0; i < len(toCreate); i += batchSize {
			end := i + batchSize
			if end > len(toCreate) {
				end = len(toCreate)
			}

			batch := toCreate[i:end]
			if err := h.DB.CreateInBatches(&batch, batchSize).Error; err != nil {
				result.Failed += len(batch)
				result.Errors = append(result.Errors, fmt.Sprintf("批量创建规则失败: %v", err))
			} else {
				result.Success += len(batch)
				for _, createdRule := range batch {
					result.ImportedIDs = append(result.ImportedIDs, createdRule.ID)
				}
			}
		}
	}

	// 批量更新规则
	for _, rule := range toUpdate {
		if err := h.DB.Save(&rule).Error; err != nil {
			result.Failed++
			result.Errors = append(result.Errors, fmt.Sprintf("更新指纹 '%s' 失败: %v", rule.Name, err))
		} else {
			result.Success++
			result.ImportedIDs = append(result.ImportedIDs, rule.ID)
		}
	}

	// 处理智能合并
	for _, mergeItem := range toMerge {
		merged, mergeErr := h.mergeFingerprints(mergeItem.existing, &mergeItem.new)
		if mergeErr != nil {
			result.Failed++
			result.Errors = append(result.Errors, fmt.Sprintf("合并指纹 '%s' 失败: %v", mergeItem.new.Name, mergeErr))
			continue
		}

		// 保存合并后的规则
		if err := h.DB.Save(merged).Error; err != nil {
			result.Failed++
			result.Errors = append(result.Errors, fmt.Sprintf("保存合并指纹 '%s' 失败: %v", merged.Name, err))
		} else {
			result.Success++
			result.ImportedIDs = append(result.ImportedIDs, merged.ID)
		}
	}

	return result
}

// 智能合并指纹规则
func (h *FingerprintImportHandler) mergeFingerprints(existing *models.FingerprintRule, new *models.FingerprintRule) (*models.FingerprintRule, error) {
	// 解析现有规则
	var existingRules []models.FingerprintRuleData
	if err := json.Unmarshal([]byte(existing.Rules), &existingRules); err != nil {
		return nil, fmt.Errorf("解析现有规则失败: %v", err)
	}

	// 解析新规则
	var newRules []models.FingerprintRuleData
	if err := json.Unmarshal([]byte(new.Rules), &newRules); err != nil {
		return nil, fmt.Errorf("解析新规则失败: %v", err)
	}

	// 按类型分组规则，便于实现"或"逻辑
	ruleGroups := make(map[string][]models.FingerprintRuleData)

	// 添加现有规则
	for _, rule := range existingRules {
		groupKey := fmt.Sprintf("%s:%s", rule.Type, rule.Method)
		ruleGroups[groupKey] = append(ruleGroups[groupKey], rule)
	}

	// 添加新规则，实现智能合并
	for _, newRule := range newRules {
		groupKey := fmt.Sprintf("%s:%s", newRule.Type, newRule.Method)

		// 检查是否已有相同的规则内容
		isDuplicate := false
		for i, existingRule := range ruleGroups[groupKey] {
			if existingRule.Content == newRule.Content {
				// 相同内容，保留置信度更高的
				if newRule.Confidence > existingRule.Confidence {
					ruleGroups[groupKey][i] = newRule
				}
				isDuplicate = true
				break
			}
		}

		if !isDuplicate {
			ruleGroups[groupKey] = append(ruleGroups[groupKey], newRule)
		}
	}

	// 优化规则：对每个组内的规则进行优化
	var optimizedRules []models.FingerprintRuleData
	for groupKey, rules := range ruleGroups {
		if len(rules) == 0 {
			continue
		}

		// 根据规则类型进行不同的优化策略
		ruleType := strings.Split(groupKey, ":")[0]
		optimized := h.optimizeRuleGroup(ruleType, rules)
		optimizedRules = append(optimizedRules, optimized...)
	}

	// 按优先级排序：高置信度的规则优先
	sort.Slice(optimizedRules, func(i, j int) bool {
		// 先按类型重要性排序
		typeWeight := map[string]int{
			"favicon": 10, "title": 9, "header": 8, "body": 7, "path": 6, "status": 5,
		}
		weightI := typeWeight[optimizedRules[i].Type]
		weightJ := typeWeight[optimizedRules[j].Type]

		if weightI != weightJ {
			return weightI > weightJ
		}

		// 再按置信度排序
		return optimizedRules[i].Confidence > optimizedRules[j].Confidence
	})

	// 限制规则数量，避免过多规则导致误判
	maxRules := 15
	if len(optimizedRules) > maxRules {
		optimizedRules = optimizedRules[:maxRules]
	}

	// 构建合并后的规则
	mergedRulesJSON, err := json.Marshal(optimizedRules)
	if err != nil {
		return nil, fmt.Errorf("序列化合并规则失败: %v", err)
	}

	// 创建合并后的指纹规则
	merged := *existing // 复制现有规则
	merged.Rules = string(mergedRulesJSON)

	// 更新描述
	if !strings.Contains(merged.Description, "智能合并") {
		merged.Description = fmt.Sprintf("%s (智能合并: %s + %s)", merged.Description, existing.Author, new.Author)
	}

	// 更新作者信息
	if merged.Author != new.Author && !strings.Contains(merged.Author, new.Author) {
		merged.Author = fmt.Sprintf("%s & %s", merged.Author, new.Author)
	}

	// 重新计算优先级
	parser := fingerprint.NewFingerprintParser()
	newPriority := parser.CalculatePriority(merged.Name, merged.Category, len(optimizedRules))

	// 合并后的规则优先级应该更高（但不超过10）
	merged.Priority = newPriority + 1
	if merged.Priority > 10 {
		merged.Priority = 10
	}
	if merged.Priority < existing.Priority {
		merged.Priority = existing.Priority
	}

	return &merged, nil
}

// 优化规则组：实现"或"逻辑优化
func (h *FingerprintImportHandler) optimizeRuleGroup(ruleType string, rules []models.FingerprintRuleData) []models.FingerprintRuleData {
	if len(rules) <= 1 {
		return rules
	}

	switch ruleType {
	case "body", "header":
		// 对于body和header规则，合并相似的关键词
		return h.optimizeKeywordRules(rules)
	case "title":
		// 对于title规则，保留最具代表性的
		return h.optimizeTitleRules(rules)
	case "favicon":
		// favicon规则保持独立，不合并
		return rules
	case "path":
		// path规则合并相似路径
		return h.optimizePathRules(rules)
	default:
		// 其他类型规则，按置信度排序并限制数量
		sort.Slice(rules, func(i, j int) bool {
			return rules[i].Confidence > rules[j].Confidence
		})
		if len(rules) > 5 {
			rules = rules[:5]
		}
		return rules
	}
}

// 优化关键词规则
func (h *FingerprintImportHandler) optimizeKeywordRules(rules []models.FingerprintRuleData) []models.FingerprintRuleData {
	// 按置信度分组
	highConfidence := []models.FingerprintRuleData{}
	mediumConfidence := []models.FingerprintRuleData{}
	lowConfidence := []models.FingerprintRuleData{}

	for _, rule := range rules {
		if rule.Confidence >= 0.8 {
			highConfidence = append(highConfidence, rule)
		} else if rule.Confidence >= 0.6 {
			mediumConfidence = append(mediumConfidence, rule)
		} else {
			lowConfidence = append(lowConfidence, rule)
		}
	}

	// 构建优化后的规则集
	var optimized []models.FingerprintRuleData

	// 保留所有高置信度规则
	optimized = append(optimized, highConfidence...)

	// 中等置信度规则最多保留3个
	if len(mediumConfidence) > 3 {
		sort.Slice(mediumConfidence, func(i, j int) bool {
			return mediumConfidence[i].Confidence > mediumConfidence[j].Confidence
		})
		mediumConfidence = mediumConfidence[:3]
	}
	optimized = append(optimized, mediumConfidence...)

	// 低置信度规则最多保留1个
	if len(lowConfidence) > 0 {
		sort.Slice(lowConfidence, func(i, j int) bool {
			return lowConfidence[i].Confidence > lowConfidence[j].Confidence
		})
		optimized = append(optimized, lowConfidence[0])
	}

	return optimized
}

// 优化标题规则
func (h *FingerprintImportHandler) optimizeTitleRules(rules []models.FingerprintRuleData) []models.FingerprintRuleData {
	// 标题规则通常很重要，保留置信度最高的几个
	sort.Slice(rules, func(i, j int) bool {
		return rules[i].Confidence > rules[j].Confidence
	})

	maxTitleRules := 3
	if len(rules) > maxTitleRules {
		rules = rules[:maxTitleRules]
	}

	return rules
}

// 优化路径规则
func (h *FingerprintImportHandler) optimizePathRules(rules []models.FingerprintRuleData) []models.FingerprintRuleData {
	// 去除重复和过于通用的路径
	uniquePaths := make(map[string]models.FingerprintRuleData)

	for _, rule := range rules {
		// 过滤过于通用的路径
		if len(rule.Content) < 3 || rule.Content == "/" || rule.Content == "/index" {
			continue
		}

		if existing, exists := uniquePaths[rule.Content]; !exists || rule.Confidence > existing.Confidence {
			uniquePaths[rule.Content] = rule
		}
	}

	var optimized []models.FingerprintRuleData
	for _, rule := range uniquePaths {
		optimized = append(optimized, rule)
	}

	// 按置信度排序并限制数量
	sort.Slice(optimized, func(i, j int) bool {
		return optimized[i].Confidence > optimized[j].Confidence
	})

	maxPathRules := 5
	if len(optimized) > maxPathRules {
		optimized = optimized[:maxPathRules]
	}

	return optimized
}

// GetSupportedFormats 获取支持的文件格式
func (h *FingerprintImportHandler) GetSupportedFormats(c *gin.Context) {
	formats := []map[string]interface{}{
		{
			"name":        "Ehole 3.1",
			"key":         "ehole",
			"description": "Ehole 3.1 指纹格式，包含cms、method、location、keyword字段",
			"example":     `{"fingerprint": [{"cms": "Apache", "method": "keyword", "location": "header", "keyword": ["Apache"]}]}`,
		},
		{
			"name":        "Finger",
			"key":         "finger",
			"description": "通用Finger指纹格式，与Ehole格式相同",
			"example":     `{"fingerprint": [{"cms": "Nginx", "method": "keyword", "location": "header", "keyword": ["nginx"]}]}`,
		},
		{
			"name":        "FingerprintHub",
			"key":         "fingerprintHub",
			"description": "FingerprintHub 指纹格式，支持request_method、keyword、headers、favicon_hash字段",
			"example":     `[{"name": "WordPress", "request_method": "get", "keyword": ["wp-content"], "headers": {"X-Pingback": "*"}}]`,
		},
		{
			"name":        "WebFingerprint V4",
			"key":         "web_fingerprint_v4",
			"description": "WebFingerprint V4 指纹格式，支持复杂的http matchers",
			"example":     `[{"id": "apache", "info": {"name": "Apache"}, "http": [{"method": "GET", "matchers": [{"type": "word", "words": ["Apache"]}]}]}]`,
		},
		{
			"name":        "自动检测",
			"key":         "auto",
			"description": "自动检测文件格式并解析",
			"example":     "支持上述所有格式的自动识别",
		},
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data":    formats,
	})
}

// ValidateFingerprintFile 验证指纹文件
func (h *FingerprintImportHandler) ValidateFingerprintFile(c *gin.Context) {
	// 获取上传的文件
	file, err := c.FormFile("file")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "请选择要验证的指纹文件",
			"error":   err.Error(),
		})
		return
	}

	// 读取文件内容
	fileContent, err := file.Open()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "读取文件失败",
			"error":   err.Error(),
		})
		return
	}
	defer fileContent.Close()

	content, err := io.ReadAll(fileContent)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "读取文件内容失败",
			"error":   err.Error(),
		})
		return
	}

	// 获取文件类型
	fileType := c.PostForm("type")
	if fileType == "" {
		fileType = "auto"
	}

	// 解析指纹文件（仅验证，不保存）
	rules, err := h.Parser.ParseFingerprints(content, fileType)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": "文件格式验证失败",
			"error":   err.Error(),
		})
		return
	}

	// 统计信息
	categories := make(map[string]int)
	for _, rule := range rules {
		categories[rule.Category]++
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "文件格式验证成功",
		"data": map[string]interface{}{
			"total":      len(rules),
			"categories": categories,
			"preview":    rules[:minInt(5, len(rules))], // 预览前5个规则
		},
	})
}

// GetImportHistory 获取导入历史
func (h *FingerprintImportHandler) GetImportHistory(c *gin.Context) {
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "20"))
	offset := (page - 1) * limit

	var total int64
	h.DB.Model(&models.FingerprintRule{}).Count(&total)

	var rules []models.FingerprintRule
	result := h.DB.Order("created_at DESC").Offset(offset).Limit(limit).Find(&rules)
	if result.Error != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "获取导入历史失败",
			"error":   result.Error.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data": map[string]interface{}{
			"total": total,
			"rules": rules,
			"page":  page,
			"limit": limit,
		},
	})
}



// batchImportRulesWithProgress 带进度回调的批量导入指纹规则
func (h *FingerprintImportHandler) batchImportRulesWithProgress(taskID string, rules []models.FingerprintRule, skipDuplicates, overwrite, smartMerge bool) *ImportResult {
	result := &ImportResult{
		Success: 0,
		Skipped: 0,
		Failed:  0,
		Details: make([]ImportDetail, 0),
	}

	if len(rules) == 0 {
		return result
	}

	// 更新进度：开始检查重复规则
	taskManager.UpdateTask(taskID, func(task *ImportTask) {
		task.Message = "正在检查重复规则..."
		task.Progress = 15
	})

	// 批量获取现有规则（优化性能）
	var existingRules []models.FingerprintRule
	existingRuleMap := make(map[string]models.FingerprintRule)

	if err := h.DB.Find(&existingRules).Error; err == nil {
		for _, rule := range existingRules {
			existingRuleMap[strings.ToLower(rule.Name)] = rule
		}
	}

	// 分类规则
	var toCreate []models.FingerprintRule
	var toUpdate []models.FingerprintRule
	var toMerge []struct {
		existing models.FingerprintRule
		new      models.FingerprintRule
	}
	
	log.Printf("🔍 开始分类导入规则，总计: %d 条", len(rules))
	log.Printf("📊 导入参数 - skipDuplicates: %v, overwrite: %v, smartMerge: %v", skipDuplicates, overwrite, smartMerge)

	// 进度计算
	totalRules := len(rules)
	processedRules := 0
	batchSize := 50 // 每批处理50个规则

	for i, rule := range rules {
		processedRules++

		// 更新进度（15% - 70%）
		if processedRules%10 == 0 || i == totalRules-1 {
			progress := 15 + int(float64(processedRules)/float64(totalRules)*55)
			taskManager.UpdateTask(taskID, func(task *ImportTask) {
				task.ProcessedRules = processedRules
				task.Progress = progress
				task.Message = fmt.Sprintf("正在分析规则 %d/%d...", processedRules, totalRules)
			})
		}

		lowerName := strings.ToLower(rule.Name)
		if existing, exists := existingRuleMap[lowerName]; exists {
			if skipDuplicates {
				result.Skipped++
				result.Details = append(result.Details, ImportDetail{
					Name:   rule.Name,
					Status: "skipped",
					Reason: "规则已存在，跳过导入",
				})
				continue
			}

			if smartMerge {
				toMerge = append(toMerge, struct {
					existing models.FingerprintRule
					new      models.FingerprintRule
				}{existing, rule})
			} else if overwrite {
				rule.ID = existing.ID
				toUpdate = append(toUpdate, rule)
			} else {
				result.Skipped++
				result.Details = append(result.Details, ImportDetail{
					Name:   rule.Name,
					Status: "skipped",
					Reason: "规则已存在，未启用覆盖选项",
				})
			}
		} else {
			toCreate = append(toCreate, rule)
		}
	}

	// 批量创建新规则
	if len(toCreate) > 0 {
		log.Printf("✅ 准备创建 %d 个新规则", len(toCreate))
		taskManager.UpdateTask(taskID, func(task *ImportTask) {
			task.Message = fmt.Sprintf("正在创建 %d 个新规则...", len(toCreate))
			task.Progress = 75
		})

		// 分批创建以避免内存问题
		for i := 0; i < len(toCreate); i += batchSize {
			end := i + batchSize
			if end > len(toCreate) {
				end = len(toCreate)
			}

			batch := toCreate[i:end]
			log.Printf("🔨 正在创建批次 %d-%d, 共 %d 条规则", i+1, end, len(batch))
			if err := h.DB.CreateInBatches(batch, len(batch)).Error; err != nil {
				log.Printf("❌ 批量创建失败: %v", err)
				for _, rule := range batch {
					result.Failed++
					result.Details = append(result.Details, ImportDetail{
						Name:   rule.Name,
						Status: "failed",
						Reason: fmt.Sprintf("创建失败: %v", err),
					})
				}
			} else {
				log.Printf("✅ 成功创建 %d 条规则", len(batch))
				for _, rule := range batch {
					result.Success++
					result.Details = append(result.Details, ImportDetail{
						Name:   rule.Name,
						Status: "created",
						Reason: "成功创建新规则",
					})
				}
			}
		}
	}

	// 批量更新规则
	if len(toUpdate) > 0 {
		taskManager.UpdateTask(taskID, func(task *ImportTask) {
			task.Message = fmt.Sprintf("正在更新 %d 个规则...", len(toUpdate))
			task.Progress = 85
		})

		for _, rule := range toUpdate {
			if err := h.DB.Save(&rule).Error; err != nil {
				result.Failed++
				result.Details = append(result.Details, ImportDetail{
					Name:   rule.Name,
					Status: "failed",
					Reason: fmt.Sprintf("更新失败: %v", err),
				})
			} else {
				result.Success++
				result.Details = append(result.Details, ImportDetail{
					Name:   rule.Name,
					Status: "updated",
					Reason: "成功更新规则",
				})
			}
		}
	}

	// 智能合并规则
	if len(toMerge) > 0 {
		taskManager.UpdateTask(taskID, func(task *ImportTask) {
			task.Message = fmt.Sprintf("正在智能合并 %d 个规则...", len(toMerge))
			task.Progress = 90
		})

		for _, pair := range toMerge {
			mergedRule, err := h.smartMerge(pair.existing, pair.new)
			if err != nil {
				result.Failed++
				result.Details = append(result.Details, ImportDetail{
					Name:   pair.new.Name,
					Status: "failed",
					Reason: fmt.Sprintf("合并失败: %v", err),
				})
				continue
			}

			if err := h.DB.Save(&mergedRule).Error; err != nil {
				result.Failed++
				result.Details = append(result.Details, ImportDetail{
					Name:   pair.new.Name,
					Status: "failed",
					Reason: fmt.Sprintf("保存合并规则失败: %v", err),
				})
			} else {
				result.Success++
				result.Details = append(result.Details, ImportDetail{
					Name:   pair.new.Name,
					Status: "merged",
					Reason: "成功智能合并规则",
				})
			}
		}
	}

	// 最终更新任务结果
	taskManager.UpdateTask(taskID, func(task *ImportTask) {
		task.SuccessCount = result.Success
		task.SkippedCount = result.Skipped
		task.FailedCount = result.Failed
		task.Progress = 95
		task.Message = "正在完成导入..."
	})

	return result
}

// smartMerge 智能合并两个指纹规则
func (h *FingerprintImportHandler) smartMerge(existing models.FingerprintRule, new models.FingerprintRule) (models.FingerprintRule, error) {
	// 直接使用现有的mergeFingerprints方法
	mergedRule, err := h.mergeFingerprints(&existing, &new)
	if err != nil {
		return existing, fmt.Errorf("合并指纹规则失败: %v", err)
	}

	return *mergedRule, nil
}
