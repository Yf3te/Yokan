package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"yokantest2/internal/models"
	"yokantest2/internal/services"
)

// GitHubLeakHandler GitHub 泄露扫描处理器
type GitHubLeakHandler struct {
	db        *gorm.DB
	scanner   *services.GitHubLeakScanner
	cancelsMu sync.Mutex
	cancels   map[uint]context.CancelFunc
}

// NewGitHubLeakHandler 创建 GitHub 泄露扫描处理器
func NewGitHubLeakHandler(db *gorm.DB, apiToken string) *GitHubLeakHandler {
	return &GitHubLeakHandler{
		db:      db,
		scanner: services.NewGitHubLeakScanner(db, apiToken),
		cancels: make(map[uint]context.CancelFunc),
	}
}

// CreateScanTaskRequest 创建扫描任务请求
type CreateScanTaskRequest struct {
	ProjectID      uint     `json:"project_id"`
	Name           string   `json:"name" binding:"required"`
	Domain         string   `json:"domain"`
	Organization   string   `json:"organization"`
	Keywords       []string `json:"keywords"`
	FileTypes      []string `json:"file_types"`
	MaxResults     int      `json:"max_results"`
	IncludePrivate bool     `json:"include_private"`
	SearchMode     string   `json:"search_mode"` // custom=自定义搜索, system=系统构建搜索
}

// CreateScanTask 创建扫描任务
func (h *GitHubLeakHandler) CreateScanTask(c *gin.Context) {
	var req CreateScanTaskRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// 序列化数组字段
	keywordsJSON, _ := json.Marshal(req.Keywords)
	fileTypesJSON, _ := json.Marshal(req.FileTypes)

	// 默认搜索模式为自定义
	searchMode := req.SearchMode
	if searchMode == "" {
		searchMode = "custom"
	}

	// 创建任务
	task := models.GitHubLeakTask{
		ProjectID:      req.ProjectID,
		Name:           req.Name,
		Domain:         req.Domain,
		Organization:   req.Organization,
		Keywords:       string(keywordsJSON),
		FileTypes:      string(fileTypesJSON),
		MaxResults:     req.MaxResults,
		IncludePrivate: req.IncludePrivate,
		SearchMode:     searchMode,
		Status:         "pending",
		Progress:       0,
	}

	if task.MaxResults == 0 {
		task.MaxResults = 100
	}

	if err := h.db.Create(&task).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "创建任务失败"})
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	h.cancelsMu.Lock()
	h.cancels[task.ID] = cancel
	h.cancelsMu.Unlock()

	// 异步执行扫描
	go h.executeScan(ctx, task.ID)

	c.JSON(http.StatusOK, gin.H{
		"message": "任务创建成功",
		"task_id": task.ID,
	})
}

// executeScan 执行扫描
func (h *GitHubLeakHandler) executeScan(ctx context.Context, taskID uint) {
	defer func() {
		h.cancelsMu.Lock()
		delete(h.cancels, taskID)
		h.cancelsMu.Unlock()
	}()

	// 获取任务
	var task models.GitHubLeakTask
	if err := h.db.First(&task, taskID).Error; err != nil {
		fmt.Printf("❌ 获取任务失败: %v\n", err)
		return
	}

	// 更新任务状态
	now := time.Now()
	task.Status = "running"
	task.StartedAt = &now
	h.db.Save(&task)

	// 🔥 从配置文件读取 GitHub Token
	githubToken := h.loadGitHubTokenFromConfig()
	if githubToken != "" {
		fmt.Printf("✅ 从配置文件加载 GitHub Token\n")
		// 使用新的 token 创建 scanner
		h.scanner = services.NewGitHubLeakScanner(h.db, githubToken)
	}

	// 解析配置
	var keywords []string
	var fileTypes []string
	json.Unmarshal([]byte(task.Keywords), &keywords)
	json.Unmarshal([]byte(task.FileTypes), &fileTypes)

	config := services.GitHubScanConfig{
		Keywords:       keywords,
		Domain:         task.Domain,
		Organization:   task.Organization,
		MaxResults:     task.MaxResults,
		IncludePrivate: task.IncludePrivate,
		FileTypes:      fileTypes,
		SearchMode:     task.SearchMode, // 传递搜索模式
	}

	results, err := h.scanner.ExecuteScan(ctx, config)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			task.Status = "cancelled"
			task.ErrorMessage = "用户取消"
			completedAt := time.Now()
			task.CompletedAt = &completedAt
			task.Progress = 100
			h.db.Save(&task)
			fmt.Printf("⏹️ 扫描任务 %d 已取消\n", task.ID)
			return
		}
		task.Status = "failed"
		task.ErrorMessage = err.Error()
		completedAt := time.Now()
		task.CompletedAt = &completedAt
		h.db.Save(&task)
		fmt.Printf("❌ 扫描失败: %v\n", err)
		return
	}

	if ctx.Err() != nil {
		task.Status = "cancelled"
		task.ErrorMessage = "用户取消"
		completedAt := time.Now()
		task.CompletedAt = &completedAt
		task.Progress = 100
		h.db.Save(&task)
		fmt.Printf("⏹️ 扫描任务 %d 已取消\n", task.ID)
		return
	}

	// 保存结果
	if err := h.scanner.SaveResults(task.ID, task.ProjectID, results); err != nil {
		task.Status = "failed"
		task.ErrorMessage = fmt.Sprintf("保存结果失败: %v", err)
		completedAt := time.Now()
		task.CompletedAt = &completedAt
		h.db.Save(&task)
		fmt.Printf("❌ 保存结果失败: %v\n", err)
		return
	}

	// 更新任务状态
	task.Status = "completed"
	task.Progress = 100
	task.TotalResults = len(results)
	completedAt := time.Now()
	task.CompletedAt = &completedAt
	h.db.Save(&task)

	fmt.Printf("✅ 扫描任务 %d 完成，发现 %d 个潜在泄露\n", task.ID, len(results))
}

// CancelTask 取消正在执行的 GitHub 泄露扫描任务
func (h *GitHubLeakHandler) CancelTask(c *gin.Context) {
	taskIDParam := c.Param("id")
	taskID64, err := strconv.ParseUint(taskIDParam, 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "无效的任务ID"})
		return
	}
	taskID := uint(taskID64)

	var task models.GitHubLeakTask
	if err := h.db.First(&task, taskID).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "任务不存在"})
		return
	}

	h.cancelsMu.Lock()
	cancel := h.cancels[taskID]
	h.cancelsMu.Unlock()
	if cancel != nil {
		cancel()
	}

	now := time.Now()
	updates := map[string]interface{}{
		"status":        "cancelled",
		"progress":      100,
		"error_message": "用户取消",
		"completed_at":  &now,
	}
	if err := h.db.Model(&models.GitHubLeakTask{}).Where("id = ?", taskID).Updates(updates).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "取消任务失败"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "任务已取消", "task_id": taskID, "status": "cancelled"})
}

// GetTaskList 获取任务列表
func (h *GitHubLeakHandler) GetTaskList(c *gin.Context) {
	projectID := c.Query("project_id")
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "20"))

	query := h.db.Model(&models.GitHubLeakTask{})

	if projectID != "" {
		query = query.Where("project_id = ?", projectID)
	}

	var total int64
	query.Count(&total)

	var tasks []models.GitHubLeakTask
	offset := (page - 1) * pageSize
	if err := query.Order("created_at DESC").Offset(offset).Limit(pageSize).Find(&tasks).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "获取任务列表失败"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"total":     total,
		"page":      page,
		"page_size": pageSize,
		"tasks":     tasks,
	})
}

// GetTaskDetail 获取任务详情
func (h *GitHubLeakHandler) GetTaskDetail(c *gin.Context) {
	taskID := c.Param("id")

	var task models.GitHubLeakTask
	if err := h.db.First(&task, taskID).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "任务不存在"})
		return
	}

	c.JSON(http.StatusOK, task)
}

// GetTaskResults 获取任务结果
func (h *GitHubLeakHandler) GetTaskResults(c *gin.Context) {
	taskID := c.Param("id")
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "50"))
	severity := c.Query("severity")
	leakType := c.Query("leak_type")

	query := h.db.Model(&models.GitHubLeakResult{}).Where("task_id = ?", taskID)

	if severity != "" {
		query = query.Where("severity = ?", severity)
	}
	if leakType != "" {
		query = query.Where("leak_type = ?", leakType)
	}

	var total int64
	query.Count(&total)

	var results []models.GitHubLeakResult
	offset := (page - 1) * pageSize
	if err := query.Order("severity DESC, created_at DESC").Offset(offset).Limit(pageSize).Find(&results).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "获取结果失败"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"total":     total,
		"page":      page,
		"page_size": pageSize,
		"results":   results,
	})
}

// GetStatistics 获取统计信息
func (h *GitHubLeakHandler) GetStatistics(c *gin.Context) {
	taskID := c.Param("id")

	var results []services.LeakResult
	var dbResults []models.GitHubLeakResult

	if err := h.db.Where("task_id = ?", taskID).Find(&dbResults).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "获取结果失败"})
		return
	}

	// 转换为服务层结果
	for _, r := range dbResults {
		results = append(results, services.LeakResult{
			Repository:  r.Repository,
			FilePath:    r.FilePath,
			FileURL:     r.FileURL,
			LeakType:    r.LeakType,
			Content:     r.Content,
			Severity:    r.Severity,
			Description: r.Description,
			FoundAt:     r.FoundAt,
		})
	}

	stats := h.scanner.GetStatistics(results)

	c.JSON(http.StatusOK, stats)
}

// DeleteTask 删除任务
func (h *GitHubLeakHandler) DeleteTask(c *gin.Context) {
	taskID := c.Param("id")

	// 删除任务结果
	h.db.Where("task_id = ?", taskID).Delete(&models.GitHubLeakResult{})

	// 删除任务
	if err := h.db.Delete(&models.GitHubLeakTask{}, taskID).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "删除任务失败"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "删除成功"})
}

// UpdateResultStatus 更新结果状态
func (h *GitHubLeakHandler) UpdateResultStatus(c *gin.Context) {
	resultID := c.Param("id")

	var req struct {
		Verified      *bool  `json:"verified"`
		FalsePositive *bool  `json:"false_positive"`
		Notes         string `json:"notes"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	updates := make(map[string]interface{})
	if req.Verified != nil {
		updates["verified"] = *req.Verified
	}
	if req.FalsePositive != nil {
		updates["false_positive"] = *req.FalsePositive
	}
	if req.Notes != "" {
		updates["notes"] = req.Notes
	}

	if err := h.db.Model(&models.GitHubLeakResult{}).Where("id = ?", resultID).Updates(updates).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "更新失败"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "更新成功"})
}

// ExportResults 导出结果
func (h *GitHubLeakHandler) ExportResults(c *gin.Context) {
	taskID := c.Param("id")
	format := c.DefaultQuery("format", "json")

	var results []models.GitHubLeakResult
	if err := h.db.Where("task_id = ?", taskID).Find(&results).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "获取结果失败"})
		return
	}

	switch format {
	case "json":
		c.JSON(http.StatusOK, results)
	case "csv":
		// TODO: 实现 CSV 导出
		c.JSON(http.StatusNotImplemented, gin.H{"error": "CSV 导出功能待实现"})
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "不支持的导出格式"})
	}
}

// loadGitHubTokenFromConfig 从配置文件加载 GitHub Token
func (h *GitHubLeakHandler) loadGitHubTokenFromConfig() string {
	configPath := "data/global-config.json"

	data, err := os.ReadFile(configPath)
	if err != nil {
		fmt.Printf("⚠️ 读取配置文件失败: %v\n", err)
		return ""
	}

	var config map[string]interface{}
	if err := json.Unmarshal(data, &config); err != nil {
		fmt.Printf("⚠️ 解析配置文件失败: %v\n", err)
		return ""
	}

	// 获取 github.token
	if github, ok := config["github"].(map[string]interface{}); ok {
		if token, ok := github["token"].(string); ok && token != "" {
			return token
		}
	}

	return ""
}
