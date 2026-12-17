package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"yokantest2/internal/models/task"
	"yokantest2/internal/scanner/infogathering"
	"yokantest2/internal/scanner/subdomain"
	"yokantest2/internal/utils"
)

// InfoGatheringHandler 处理信息收集相关API
type InfoGatheringHandler struct {
	db *gorm.DB
}

// NewInfoGatheringHandler 创建信息收集处理器
func NewInfoGatheringHandler(db *gorm.DB) *InfoGatheringHandler {
	return &InfoGatheringHandler{db: db}
}

// InfoGatheringRequest 信息收集请求
type InfoGatheringRequest struct {
	ProjectID uint                           `json:"project_id" binding:"required"` // 项目ID
	Name      string                         `json:"name" binding:"required"`       // 任务名称
	Targets   []string                       `json:"targets" binding:"required"`    // 目标列表
	Options   infogathering.GatheringOptions `json:"options"`                       // 收集选项
}

// CreateInfoGatheringTask 创建信息收集任务
func (h *InfoGatheringHandler) CreateInfoGatheringTask(c *gin.Context) {
	// 添加CORS头
	c.Header("Access-Control-Allow-Origin", "*")
	c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
	c.Header("Access-Control-Allow-Headers", "Origin, Content-Type, Accept")

	// 如果是OPTIONS请求，直接返回
	if c.Request.Method == "OPTIONS" {
		c.Status(http.StatusOK)
		return
	}

	var req InfoGatheringRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "无效的请求参数",
			"error":   err.Error(),
		})
		return
	}

	// 临时禁用认证，使用默认用户ID = 1
	// 获取当前用户
	// userID, exists := c.Get("userID")
	// if !exists {
	// 	c.JSON(http.StatusUnauthorized, gin.H{
	// 		"success": false,
	// 		"message": "未授权访问",
	// 	})
	// 	return
	// }

	// 使用默认用户ID
	var userID uint = 1
	fmt.Printf("用户 %v 正在为项目 %d 创建信息收集任务\n", userID, req.ProjectID)

	// 先检查项目是否存在
	var projectExists struct {
		ID uint
	}
	if err := h.db.Table("projects").Where("id = ?", req.ProjectID).First(&projectExists).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			c.JSON(http.StatusNotFound, gin.H{
				"success": false,
				"message": "项目不存在",
			})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "检查项目失败",
			"error":   err.Error(),
		})
		return
	}

	// 开始事务
	tx := h.db.Begin()
	if tx.Error != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "创建任务失败",
			"error":   tx.Error.Error(),
		})
		return
	}

	// 将目标和配置序列化为JSON
	targetsJSON, err := json.Marshal(req.Targets)
	if err != nil {
		tx.Rollback()
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "序列化目标失败",
			"error":   err.Error(),
		})
		return
	}

	configJSON, err := json.Marshal(req.Options)
	if err != nil {
		tx.Rollback()
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "序列化配置失败",
			"error":   err.Error(),
		})
		return
	}

	// 创建任务记录
	newTask := task.Task{
		ProjectID: req.ProjectID,
		Name:      req.Name,
		Type:      "info_gathering",
		Status:    "pending",
		Progress:  0,
		Result:    fmt.Sprintf("目标数量: %d", len(req.Targets)),
		Targets:   string(targetsJSON),
		Config:    string(configJSON),
		CreatedAt: time.Now(),
		UpdatedAt: time.Now(),
	}

	// 使用GORM创建任务（兼容PostgreSQL和MySQL）
	if err := tx.Create(&newTask).Error; err != nil {
		tx.Rollback()
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "创建任务失败",
			"error":   err.Error(),
		})
		return
	}

	// 任务ID现在已经自动填充到newTask.ID中
	taskID := newTask.ID

	// 提交事务
	if err := tx.Commit().Error; err != nil {
		tx.Rollback()
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "创建任务失败",
			"error":   err.Error(),
		})
		return
	}

	// 注释掉自动启动扫描 - 现在只保存配置，等待用户手动启动
	// go h.executeRealScanTask(taskID, req)

	// 返回成功响应
	c.JSON(http.StatusOK, gin.H{
		"success":    true,
		"message":    "创建信息收集任务成功",
		"task_id":    taskID,
		"project_id": req.ProjectID,
	})
}

// GetInfoGatheringTasks 获取项目的信息收集任务列表
func (h *InfoGatheringHandler) GetInfoGatheringTasks(c *gin.Context) {
	// 添加CORS头
	c.Header("Access-Control-Allow-Origin", "*")
	c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
	c.Header("Access-Control-Allow-Headers", "Origin, Content-Type, Accept")

	// 如果是OPTIONS请求，直接返回
	if c.Request.Method == "OPTIONS" {
		c.Status(http.StatusOK)
		return
	}

	// 获取项目ID
	projectID, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "无效的项目ID",
		})
		return
	}

	// 临时禁用认证，使用默认用户ID = 1
	// 获取当前用户
	// userID, exists := c.Get("userID")
	// if !exists {
	// 	c.JSON(http.StatusUnauthorized, gin.H{
	// 		"success": false,
	// 		"message": "未授权访问",
	// 	})
	// 	return
	// }

	// 使用默认用户ID
	var userID uint = 1
	fmt.Printf("用户 %v 正在获取项目 %d 的信息收集任务列表\n", userID, projectID)

	// 检查项目是否存在且用户有权限访问
	var project struct {
		ID        uint
		CreatorID uint
	}
	if err := h.db.Table("projects").Select("id, creator_id").Where("id = ?", projectID).First(&project).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			c.JSON(http.StatusNotFound, gin.H{
				"success": false,
				"message": "项目不存在",
			})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "查询项目失败",
			"error":   err.Error(),
		})
		return
	}

	// 临时禁用权限检查
	// 检查权限
	// if project.CreatorID != userID.(uint) && userID.(uint) != 1 { // 1是管理员ID
	// 	c.JSON(http.StatusForbidden, gin.H{
	// 		"success": false,
	// 		"message": "无权访问此项目的任务",
	// 	})
	// 	return
	// }

	// 查询该项目的信息收集任务
	var tasks []struct {
		ID        uint      `json:"id"`
		Name      string    `json:"name"`
		Status    string    `json:"status"`
		Progress  float64   `json:"progress"`
		Result    string    `json:"result"`
		CreatedAt time.Time `json:"created_at"`
		UpdatedAt time.Time `json:"updated_at"`
	}

	if err := h.db.Raw(`
		SELECT id, name, status, progress, result, created_at, updated_at 
		FROM tasks 
		WHERE project_id = ? AND type = 'info_gathering'
		ORDER BY created_at DESC
	`, projectID).Scan(&tasks).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "获取任务列表失败",
			"error":   err.Error(),
		})
		return
	}

	// 构造响应
	var formattedTasks []map[string]interface{}
	for _, t := range tasks {
		formattedTasks = append(formattedTasks, map[string]interface{}{
			"id":         t.ID,
			"name":       t.Name,
			"status":     t.Status,
			"progress":   t.Progress,
			"result":     t.Result,
			"created_at": t.CreatedAt.Format("2006-01-02 15:04:05"),
			"updated_at": t.UpdatedAt.Format("2006-01-02 15:04:05"),
		})
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "获取任务列表成功",
		"tasks":   formattedTasks,
	})
}

// GetInfoGatheringTaskResult 获取信息收集任务结果
func (h *InfoGatheringHandler) GetInfoGatheringTaskResult(c *gin.Context) {
	// 添加CORS头
	c.Header("Access-Control-Allow-Origin", "*")
	c.Header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
	c.Header("Access-Control-Allow-Headers", "Origin, Content-Type, Accept")

	// 如果是OPTIONS请求，直接返回
	if c.Request.Method == "OPTIONS" {
		c.Status(http.StatusOK)
		return
	}

	// 获取任务ID
	taskID, err := strconv.Atoi(c.Param("task_id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "无效的任务ID",
		})
		return
	}

	// 临时禁用认证，使用默认用户ID = 1
	// 获取当前用户
	// userID, exists := c.Get("userID")
	// if !exists {
	// 	c.JSON(http.StatusUnauthorized, gin.H{
	// 		"success": false,
	// 		"message": "未授权访问",
	// 	})
	// 	return
	// }

	// 使用默认用户ID
	var userID uint = 1
	fmt.Printf("用户 %v 正在获取任务 %d 的结果\n", userID, taskID)

	// 查询任务信息，包括项目ID
	var taskInfo struct {
		ID        uint
		ProjectID uint
		Status    string
		Result    string
	}
	if err := h.db.Table("tasks").Select("id, project_id, status, result").Where("id = ?", taskID).First(&taskInfo).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			c.JSON(http.StatusNotFound, gin.H{
				"success": false,
				"message": "任务不存在",
			})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "获取任务信息失败",
			"error":   err.Error(),
		})
		return
	}

	// 临时禁用权限检查
	// 检查用户是否有权限访问该项目的任务
	// var project struct {
	// 	CreatorID uint
	// }
	// if err := h.db.Table("projects").Select("creator_id").Where("id = ?", taskInfo.ProjectID).First(&project).Error; err != nil {
	// 	c.JSON(http.StatusInternalServerError, gin.H{
	// 		"success": false,
	// 		"message": "检查权限失败",
	// 		"error":   err.Error(),
	// 	})
	// 	return
	// }
	//
	// // 检查权限
	// if project.CreatorID != userID.(uint) && userID.(uint) != 1 { // 1是管理员ID
	// 	c.JSON(http.StatusForbidden, gin.H{
	// 		"success": false,
	// 		"message": "无权访问此任务的结果",
	// 	})
	// 	return
	// }

	// 检查任务状态
	if taskInfo.Status != "completed" {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": fmt.Sprintf("任务尚未完成，当前状态: %s", taskInfo.Status),
		})
		return
	}

	// 返回任务结果
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "获取任务结果成功",
		"task_id": taskID,
		"result":  taskInfo.Result,
	})
}

// StartScan 启动综合扫描任务
func (h *InfoGatheringHandler) StartScan(c *gin.Context) {
	c.Header("Access-Control-Allow-Origin", "*")
	c.Header("Access-Control-Allow-Methods", "POST, OPTIONS")
	c.Header("Access-Control-Allow-Headers", "Origin, Content-Type, Accept")

	if c.Request.Method == "OPTIONS" {
		c.Status(http.StatusOK)
		return
	}

	var request struct {
		InputType        string                 `json:"input_type"`
		InputValue       string                 `json:"input_value"`
		UseSearchEngines bool                   `json:"use_search_engines"`
		Engines          []string               `json:"engines"`
		Options          map[string]interface{} `json:"options"`
	}

	if err := c.ShouldBindJSON(&request); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "请求参数错误",
			"error":   err.Error(),
		})
		return
	}

	// 创建任务ID
	taskID := fmt.Sprintf("scan_%d", time.Now().Unix())

	// TODO: 实际的扫描逻辑
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "扫描任务已启动",
		"task_id": taskID,
		"status":  "running",
	})
}

// GetScanStatus 获取扫描状态
func (h *InfoGatheringHandler) GetScanStatus(c *gin.Context) {
	taskID := c.Param("task_id")

	// 转换任务ID为整数
	taskIDInt, err := strconv.Atoi(taskID)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "无效的任务ID",
		})
		return
	}

	// 从数据库获取任务状态
	var taskInfo struct {
		ID       uint    `json:"id"`
		Status   string  `json:"status"`
		Progress float64 `json:"progress"`
		Name     string  `json:"name"`
		Result   string  `json:"result"`
	}

	if err := h.db.Table("tasks").Select("id, status, progress, name, result").Where("id = ?", taskIDInt).First(&taskInfo).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			c.JSON(http.StatusNotFound, gin.H{
				"success": false,
				"message": "任务不存在",
			})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "获取任务状态失败",
			"error":   err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success":      true,
		"task_id":      taskID,
		"status":       taskInfo.Status,
		"progress":     taskInfo.Progress,
		"current_step": taskInfo.Name,
		"message":      taskInfo.Result,
	})
}

// GetScanResult 获取扫描结果
func (h *InfoGatheringHandler) GetScanResult(c *gin.Context) {
	taskID := c.Param("task_id")

	// 转换任务ID为整数
	taskIDInt, err := strconv.Atoi(taskID)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "无效的任务ID",
		})
		return
	}

	// 从数据库获取任务结果
	var taskInfo struct {
		ID       uint    `json:"id"`
		Status   string  `json:"status"`
		Progress float64 `json:"progress"`
		Name     string  `json:"name"`
		Result   string  `json:"result"`
		Type     string  `json:"type"`
	}

	if err := h.db.Table("tasks").Select("id, status, progress, name, result, type").Where("id = ?", taskIDInt).First(&taskInfo).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			c.JSON(http.StatusNotFound, gin.H{
				"success": false,
				"message": "任务不存在",
			})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "获取任务结果失败",
			"error":   err.Error(),
		})
		return
	}

	// 解析结果数据
	var resultData map[string]interface{}
	if taskInfo.Result != "" {
		// 尝试解析JSON格式的结果
		if err := json.Unmarshal([]byte(taskInfo.Result), &resultData); err != nil {
			// 如果不是JSON格式，作为普通文本返回
			resultData = map[string]interface{}{
				"raw_output": taskInfo.Result,
				"message":    taskInfo.Result,
			}
		}
	} else {
		resultData = map[string]interface{}{
			"domains": []string{},
			"ips":     []string{},
			"ports":   []string{},
			"message": "暂无结果数据",
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"success":  true,
		"task_id":  taskID,
		"status":   taskInfo.Status,
		"progress": taskInfo.Progress,
		"name":     taskInfo.Name,
		"type":     taskInfo.Type,
		"result":   resultData,
	})
}

// StartTask 手动启动信息收集任务
func (h *InfoGatheringHandler) StartTask(c *gin.Context) {
	// 添加CORS头
	c.Header("Access-Control-Allow-Origin", "*")
	c.Header("Access-Control-Allow-Methods", "POST, OPTIONS")
	c.Header("Access-Control-Allow-Headers", "Origin, Content-Type, Accept")

	if c.Request.Method == "OPTIONS" {
		c.Status(http.StatusOK)
		return
	}

	// 获取任务ID
	taskID, err := strconv.Atoi(c.Param("task_id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "无效的任务ID",
		})
		return
	}

	// 查询任务信息
	var taskInfo struct {
		ID        uint   `json:"id"`
		ProjectID uint   `json:"project_id"`
		Name      string `json:"name"`
		Status    string `json:"status"`
		Result    string `json:"result"`
		Targets   string `json:"targets"`
		Config    string `json:"config"`
	}

	if err := h.db.Table("tasks").Select("id, project_id, name, status, result, targets, config").Where("id = ?", taskID).First(&taskInfo).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			c.JSON(http.StatusNotFound, gin.H{
				"success": false,
				"message": "任务不存在",
			})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "获取任务信息失败",
			"error":   err.Error(),
		})
		return
	}

	// 检查任务状态
	if taskInfo.Status != "pending" {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": fmt.Sprintf("任务当前状态为 %s，只能启动待执行的任务", taskInfo.Status),
		})
		return
	}

	// 从数据库反序列化目标和配置
	var targets []string
	var options infogathering.GatheringOptions

	if taskInfo.Targets != "" {
		if err := json.Unmarshal([]byte(taskInfo.Targets), &targets); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{
				"success": false,
				"message": "解析任务目标失败",
				"error":   err.Error(),
			})
			return
		}
	}

	if taskInfo.Config != "" {
		if err := json.Unmarshal([]byte(taskInfo.Config), &options); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{
				"success": false,
				"message": "解析任务配置失败",
				"error":   err.Error(),
			})
			return
		}
	}

	// 构造请求信息（从数据库获取）
	req := InfoGatheringRequest{
		ProjectID: taskInfo.ProjectID,
		Name:      taskInfo.Name,
		Targets:   targets,
		Options:   options,
	}

	// 启动扫描任务
	go h.executeRealScanTask(uint(taskID), req)

	fmt.Printf("手动启动扫描任务 %d\n", taskID)

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "扫描任务已启动",
		"task_id": taskID,
	})
}

// DeleteTask 删除信息收集任务
func (h *InfoGatheringHandler) DeleteTask(c *gin.Context) {
	// 添加CORS头
	c.Header("Access-Control-Allow-Origin", "*")
	c.Header("Access-Control-Allow-Methods", "DELETE, OPTIONS")
	c.Header("Access-Control-Allow-Headers", "Origin, Content-Type, Accept")

	if c.Request.Method == "OPTIONS" {
		c.Status(http.StatusOK)
		return
	}

	// 获取任务ID
	taskID, err := strconv.Atoi(c.Param("task_id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "无效的任务ID",
		})
		return
	}

	// 查询任务信息
	var taskInfo struct {
		ID        uint   `json:"id"`
		ProjectID uint   `json:"project_id"`
		Status    string `json:"status"`
	}

	if err := h.db.Table("tasks").Select("id, project_id, status").Where("id = ?", taskID).First(&taskInfo).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			c.JSON(http.StatusNotFound, gin.H{
				"success": false,
				"message": "任务不存在",
			})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "获取任务信息失败",
			"error":   err.Error(),
		})
		return
	}

	// 检查任务状态，运行中的任务不能删除
	if taskInfo.Status == "running" {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "运行中的任务无法删除，请先停止任务",
		})
		return
	}

	// 删除任务
	if err := h.db.Delete(&task.Task{}, taskID).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "删除任务失败",
			"error":   err.Error(),
		})
		return
	}

	fmt.Printf("删除扫描任务 %d\n", taskID)

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "任务已删除",
		"task_id": taskID,
	})
}

// StopScan 停止扫描任务
func (h *InfoGatheringHandler) StopScan(c *gin.Context) {
	taskID := c.Param("task_id")

	// TODO: 实际停止扫描逻辑
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "扫描任务已停止",
		"task_id": taskID,
	})
}

// ExportResult 导出扫描结果
func (h *InfoGatheringHandler) ExportResult(c *gin.Context) {
	taskID := c.Param("task_id")

	// TODO: 实际导出逻辑
	c.JSON(http.StatusOK, gin.H{
		"success":      true,
		"message":      "导出成功",
		"task_id":      taskID,
		"download_url": fmt.Sprintf("/downloads/%s.json", taskID),
	})
}

// SubdomainBrute 子域名爆破
func (h *InfoGatheringHandler) SubdomainBrute(c *gin.Context) {
	var request struct {
		Domain         string   `json:"domain"`
		Dictionary     string   `json:"dictionary"`
		CustomDict     string   `json:"custom_dict"`
		Threads        int      `json:"threads"`
		Timeout        int      `json:"timeout"`
		FilterWildcard bool     `json:"filter_wildcard"`
		DNSServers     []string `json:"dns_servers"`
		UsePermutation bool     `json:"use_permutation"`
	}

	if err := c.ShouldBindJSON(&request); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "请求参数错误",
			"error":   err.Error(),
		})
		return
	}

	if request.Domain == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "域名不能为空",
		})
		return
	}

	if request.Threads <= 0 {
		request.Threads = 200
	}

	// 创建扫描配置
	config := subdomain.EnhancedScanConfig{
		UseBrute:       true,
		UsePermutation: request.UsePermutation,
		FilterWildcard: request.FilterWildcard,
		Concurrency:    request.Threads,
		Timeout:        request.Timeout,
		DNSServers:     request.DNSServers,
	}

	scanner := subdomain.NewEnhancedScanner(config)
	ctx, cancel := context.WithTimeout(c.Request.Context(), 10*time.Minute)
	defer cancel()

	results, err := scanner.Scan(ctx, request.Domain)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": fmt.Sprintf("爆破失败: %v", err),
		})
		return
	}

	sources := make(map[string]int)
	for _, r := range results {
		sources[r.Source]++
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": fmt.Sprintf("子域名爆破完成，发现 %d 个子域名", len(results)),
		"data": gin.H{
			"total":      len(results),
			"subdomains": results,
			"sources":    sources,
		},
	})
}

// Fingerprint 指纹识别
func (h *InfoGatheringHandler) Fingerprint(c *gin.Context) {
	var request struct {
		URLs    []string `json:"urls"`
		Timeout int      `json:"timeout"`
		Depth   int      `json:"depth"`
	}

	if err := c.ShouldBindJSON(&request); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "请求参数错误",
			"error":   err.Error(),
		})
		return
	}

	// TODO: 实际指纹识别逻辑
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "指纹识别已启动",
		"task_id": fmt.Sprintf("fingerprint_%d", time.Now().Unix()),
	})
}

// PortScan 端口扫描
func (h *InfoGatheringHandler) PortScan(c *gin.Context) {
	var request struct {
		Targets          []string `json:"targets"`
		PortRange        string   `json:"port_range"`
		CustomPorts      string   `json:"custom_ports"`
		Speed            int      `json:"speed"`
		Timeout          int      `json:"timeout"`
		SynScan          bool     `json:"syn_scan"`
		ServiceDetection bool     `json:"service_detection"`
	}

	if err := c.ShouldBindJSON(&request); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "请求参数错误",
			"error":   err.Error(),
		})
		return
	}

	// TODO: 实际端口扫描逻辑
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "端口扫描已启动",
		"task_id": fmt.Sprintf("portscan_%d", time.Now().Unix()),
	})
}

// UrlCheck URL存活检测
func (h *InfoGatheringHandler) UrlCheck(c *gin.Context) {
	var request struct {
		URLs            []string `json:"urls"`
		Timeout         int      `json:"timeout"`
		Threads         int      `json:"threads"`
		FollowRedirects bool     `json:"follow_redirects"`
	}

	if err := c.ShouldBindJSON(&request); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "请求参数错误",
			"error":   err.Error(),
		})
		return
	}

	// TODO: 实际URL检测逻辑
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "URL存活检测已启动",
		"task_id": fmt.Sprintf("urlcheck_%d", time.Now().Unix()),
	})
}

// HostCollision Host碰撞检测
func (h *InfoGatheringHandler) HostCollision(c *gin.Context) {
	var request struct {
		Domain      string   `json:"domain"`
		Wordlist    string   `json:"wordlist"`
		CustomHosts []string `json:"custom_hosts"`
		Threads     int      `json:"threads"`
	}

	if err := c.ShouldBindJSON(&request); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "请求参数错误",
			"error":   err.Error(),
		})
		return
	}

	// TODO: 实际Host碰撞逻辑
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "Host碰撞检测已启动",
		"task_id": fmt.Sprintf("hostcollision_%d", time.Now().Unix()),
	})
}

// DirectoryScan 目录扫描
func (h *InfoGatheringHandler) DirectoryScan(c *gin.Context) {
	var request struct {
		URL        string   `json:"url"`
		Dictionary string   `json:"dictionary"`
		CustomDict string   `json:"custom_dict"`
		Threads    int      `json:"threads"`
		Extensions []string `json:"extensions"`
		Timeout    int      `json:"timeout"`
	}

	if err := c.ShouldBindJSON(&request); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "请求参数错误",
			"error":   err.Error(),
		})
		return
	}

	// TODO: 实际目录扫描逻辑
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "目录扫描已启动",
		"task_id": fmt.Sprintf("dirscan_%d", time.Now().Unix()),
	})
}

// SearchInfo 搜索引擎信息收集
func (h *InfoGatheringHandler) SearchInfo(c *gin.Context) {
	var request struct {
		Keyword    string   `json:"keyword"`
		Engines    []string `json:"engines"`
		MaxResults int      `json:"max_results"`
	}

	if err := c.ShouldBindJSON(&request); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "请求参数错误",
			"error":   err.Error(),
		})
		return
	}

	// TODO: 实际搜索引擎收集逻辑
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "搜索引擎信息收集已启动",
		"task_id": fmt.Sprintf("search_%d", time.Now().Unix()),
		"keyword": request.Keyword,
		"engines": request.Engines,
	})
}

// executeRealScanTask 执行真实的扫描任务
func (h *InfoGatheringHandler) executeRealScanTask(taskID uint, req InfoGatheringRequest) {
	fmt.Printf("开始执行真实扫描任务 %d，目标数量: %d\n", taskID, len(req.Targets))

	// 更新任务状态为运行中
	h.updateTaskStatus(taskID, "running", 0.0, "正在初始化扫描任务...")

	// 扫描配置
	scanConfig := struct {
		MaxConcurrent       int
		DNSTimeout          time.Duration
		PortScanTimeout     time.Duration
		HTTPTimeout         time.Duration
		EnablePortScan      bool
		EnableFingerprint   bool
		EnableSubdomain     bool
		EnableURLCollection bool
	}{
		MaxConcurrent:       10, // 最大并发数
		DNSTimeout:          5 * time.Second,
		PortScanTimeout:     3 * time.Second,
		HTTPTimeout:         5 * time.Second,
		EnablePortScan:      true,
		EnableFingerprint:   true,
		EnableSubdomain:     true,
		EnableURLCollection: true,
	}

	// 从请求选项中读取配置
	if req.Options.Threads > 0 && req.Options.Threads <= 50 {
		scanConfig.MaxConcurrent = req.Options.Threads
	}
	if req.Options.Timeout > 0 && req.Options.Timeout <= 60 {
		scanConfig.HTTPTimeout = time.Duration(req.Options.Timeout) * time.Second
		scanConfig.DNSTimeout = time.Duration(req.Options.Timeout) * time.Second
	}

	fmt.Printf("扫描配置: 并发数=%d, DNS超时=%v, HTTP超时=%v\n",
		scanConfig.MaxConcurrent, scanConfig.DNSTimeout, scanConfig.HTTPTimeout)

	// 创建结果收集器
	results := make(map[string]interface{})
	results["domains"] = []string{}
	results["subdomains"] = []string{}
	results["ips"] = []string{}
	results["ports"] = []string{}
	results["fingerprints"] = []string{}
	results["urls"] = []string{}
	results["scan_info"] = map[string]interface{}{
		"start_time":    time.Now().Format("2006-01-02 15:04:05"),
		"config":        scanConfig,
		"targets_count": len(req.Targets),
	}

	totalTargets := len(req.Targets)
	completedTargets := 0

	// 创建一个通道来控制并发数
	sem := make(chan struct{}, scanConfig.MaxConcurrent)
	var wg sync.WaitGroup
	var resultsMu sync.Mutex

	// 遍历每个目标进行扫描
	for i, target := range req.Targets {
		sem <- struct{}{} // 获取信号量
		wg.Add(1)

		go func(index int, target string) {
			defer func() {
				<-sem // 释放信号量
				wg.Done()
			}()

			progress := (float64(index) / float64(totalTargets)) * 100
			h.updateTaskStatus(taskID, "running", progress, fmt.Sprintf("正在扫描目标: %s (%d/%d)", target, index+1, totalTargets))

			// 执行具体的扫描操作
			targetResults := h.scanTargetWithConfig(target, req.Options, scanConfig)

			// 合并结果（需要加锁）
			resultsMu.Lock()
			h.mergeResults(results, targetResults)
			completedTargets++
			resultsMu.Unlock()

			fmt.Printf("完成扫描目标 %s (%d/%d)\n", target, completedTargets, totalTargets)
		}(i, target)
	}

	// 等待所有扫描完成
	wg.Wait()

	// 添加扫描完成信息
	if scanInfo, ok := results["scan_info"].(map[string]interface{}); ok {
		scanInfo["end_time"] = time.Now().Format("2006-01-02 15:04:05")
		scanInfo["duration"] = time.Since(time.Now()).String()
	}

	// 将结果转换为JSON
	resultJSON, err := json.Marshal(results)
	if err != nil {
		h.updateTaskStatus(taskID, "failed", 100.0, fmt.Sprintf("结果序列化失败: %s", err.Error()))
		return
	}

	// 更新任务完成状态
	h.updateTaskStatus(taskID, "completed", 100.0, string(resultJSON))
	fmt.Printf("扫描任务 %d 完成，发现 %d 个子域名，%d 个IP，%d 个端口\n",
		taskID, len(results["subdomains"].([]string)), len(results["ips"].([]string)), len(results["ports"].([]string)))
}

// updateTaskStatus 更新任务状态
func (h *InfoGatheringHandler) updateTaskStatus(taskID uint, status string, progress float64, result string) {
	h.db.Exec(
		"UPDATE tasks SET status = ?, progress = ?, result = ?, updated_at = ? WHERE id = ?",
		status, progress, result, time.Now(), taskID,
	)
}

// classifyTarget 分类目标类型
func (h *InfoGatheringHandler) classifyTarget(target string) string {
	// 检查是否为URL
	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		return "url"
	}

	// 检查是否为IP地址
	if net.ParseIP(target) != nil {
		return "ip"
	}

	// 检查是否为IP:端口格式
	if strings.Contains(target, ":") {
		parts := strings.Split(target, ":")
		if len(parts) == 2 && net.ParseIP(parts[0]) != nil {
			return "ip"
		}
	}

	// 检查是否包含域名特征（包含点且符合域名格式）
	if strings.Contains(target, ".") && isValidDomain(target) {
		return "domain"
	}

	// 其他情况视为公司名
	return "company"
}

// extractDomainFromURL 从URL中提取域名
func (h *InfoGatheringHandler) extractDomainFromURL(urlStr string) string {
	// 移除协议前缀
	if strings.HasPrefix(urlStr, "http://") {
		urlStr = strings.TrimPrefix(urlStr, "http://")
	} else if strings.HasPrefix(urlStr, "https://") {
		urlStr = strings.TrimPrefix(urlStr, "https://")
	}

	// 移除路径部分
	if pathIndex := strings.Index(urlStr, "/"); pathIndex != -1 {
		urlStr = urlStr[:pathIndex]
	}

	// 移除端口部分
	if portIndex := strings.Index(urlStr, ":"); portIndex != -1 {
		urlStr = urlStr[:portIndex]
	}

	return urlStr
}

// isValidDomain 检查是否为有效域名格式
func isValidDomain(domain string) bool {
	// 简单的域名格式检查
	if len(domain) == 0 || len(domain) > 253 {
		return false
	}

	// 不能以点开头或结尾
	if strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") {
		return false
	}

	// 检查是否包含有效字符
	for _, char := range domain {
		if !((char >= 'a' && char <= 'z') ||
			(char >= 'A' && char <= 'Z') ||
			(char >= '0' && char <= '9') ||
			char == '.' || char == '-') {
			return false
		}
	}

	// 必须至少包含一个点
	return strings.Contains(domain, ".")
}

// scanTargetWithConfig 扫描单个目标（带配置）
func (h *InfoGatheringHandler) scanTargetWithConfig(target string, options infogathering.GatheringOptions, config interface{}) map[string]interface{} {
	results := make(map[string]interface{})
	results["domains"] = []string{}
	results["subdomains"] = []string{}
	results["ips"] = []string{}
	results["ports"] = []string{}
	results["fingerprints"] = []string{}
	results["urls"] = []string{}

	fmt.Printf("开始扫描目标: %s\n", target)

	// 判断目标类型，只对域名进行子域名枚举
	targetType := h.classifyTarget(target)
	fmt.Printf("目标 %s 被分类为: %s\n", target, targetType)

	var allDomains []string

	// 根据目标类型进行不同的处理
	switch targetType {
	case "domain":
		// 域名：加入域名列表并进行子域名枚举
		results["domains"] = []string{target}
		allDomains = append(allDomains, target)

		// 1. 子域名枚举
		if true { // 可以从config中控制是否启用
			subdomains := h.performSubdomainEnum(target)
			results["subdomains"] = subdomains
			allDomains = append(allDomains, subdomains...)
		}
	case "ip":
		// IP地址：直接加入IP列表，不进行子域名枚举
		results["ips"] = []string{target}
		fmt.Printf("目标 %s 是IP地址，跳过子域名枚举\n", target)
	case "company":
		// 公司名：跳过子域名枚举，可以进行其他处理（如ICP查询）
		fmt.Printf("目标 %s 是公司名，跳过子域名枚举\n", target)
		return results // 公司名不进行常规扫描
	case "url":
		// URL：提取域名部分进行处理
		extractedDomain := h.extractDomainFromURL(target)
		if extractedDomain != "" {
			results["domains"] = []string{extractedDomain}
			allDomains = append(allDomains, extractedDomain)

			// 1. 子域名枚举
			if true {
				subdomains := h.performSubdomainEnum(extractedDomain)
				results["subdomains"] = subdomains
				allDomains = append(allDomains, subdomains...)
			}
		}
	default:
		fmt.Printf("未知目标类型: %s，跳过处理\n", target)
		return results
	}

	// 2. IP解析
	ips := h.performIPResolution(allDomains)
	results["ips"] = ips

	// 3. 端口扫描
	if len(ips) > 0 { // 只有当有IP时才进行端口扫描
		ports := h.performPortScan(ips)
		results["ports"] = ports
	}

	// 4. 指纹识别
	if len(allDomains) > 0 {
		fingerprints := h.performFingerprinting(target, results["subdomains"].([]string))
		results["fingerprints"] = fingerprints
	}

	// 5. URL收集
	if len(allDomains) > 0 {
		urls := h.performURLCollection(target, results["subdomains"].([]string))
		results["urls"] = urls
	}

	return results
}

// mergeResults 合并扫描结果
func (h *InfoGatheringHandler) mergeResults(mainResults, targetResults map[string]interface{}) {
	for key, value := range targetResults {
		if slice, ok := value.([]string); ok {
			if mainSlice, exists := mainResults[key].([]string); exists {
				// 去重合并
				uniqueMap := make(map[string]bool)
				for _, item := range mainSlice {
					uniqueMap[item] = true
				}
				for _, item := range slice {
					if !uniqueMap[item] {
						mainSlice = append(mainSlice, item)
						uniqueMap[item] = true
					}
				}
				mainResults[key] = mainSlice
			}
		}
	}
}

// performSubdomainEnum 执行子域名枚举
func (h *InfoGatheringHandler) performSubdomainEnum(domain string) []string {
	fmt.Printf("正在进行子域名枚举: %s\n", domain)

	validSubdomains := []string{}
	var mu sync.Mutex
	var wg sync.WaitGroup

	// 扩展的子域名字典
	commonSubdomains := []string{
		"www", "mail", "ftp", "admin", "test", "dev", "api", "blog", "shop", "app",
		"m", "mobile", "cms", "cdn", "static", "media", "img", "images", "upload",
		"download", "files", "assets", "js", "css", "webmail", "email", "smtp",
		"pop", "imap", "ns", "ns1", "ns2", "dns", "mx", "vpn", "remote", "secure",
		"ssl", "tls", "old", "new", "beta", "alpha", "staging", "demo", "support",
		"help", "docs", "forum", "community", "wiki", "kb", "search", "db", "database",
	}

	// 并发检查每个子域名
	for _, sub := range commonSubdomains {
		wg.Add(1)
		go func(subdomain string) {
			defer wg.Done()

			fullDomain := subdomain + "." + domain

			// 验证子域名是否存在
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()

			resolver := &net.Resolver{}
			_, err := resolver.LookupIPAddr(ctx, fullDomain)
			if err == nil {
				mu.Lock()
				validSubdomains = append(validSubdomains, fullDomain)
				fmt.Printf("发现有效子域名: %s\n", fullDomain)
				mu.Unlock()
			}
		}(sub)
	}

	wg.Wait()
	fmt.Printf("发现 %d 个有效子域名\n", len(validSubdomains))
	return validSubdomains
}

// performIPResolution 执行IP解析
func (h *InfoGatheringHandler) performIPResolution(domains []string) []string {
	fmt.Printf("正在解析 %d 个域名的IP\n", len(domains))

	ips := []string{}
	uniqueIPs := make(map[string]bool)
	var mu sync.Mutex
	var wg sync.WaitGroup

	// 并发解析域名
	for _, domain := range domains {
		wg.Add(1)
		go func(d string) {
			defer wg.Done()

			// 创建带超时的上下文
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			// 解析域名
			resolver := &net.Resolver{}
			resolvedIPs, err := resolver.LookupIPAddr(ctx, d)
			if err != nil {
				fmt.Printf("解析域名 %s 失败: %v\n", d, err)
				return
			}

			mu.Lock()
			for _, ip := range resolvedIPs {
				ipStr := ip.IP.String()
				if !uniqueIPs[ipStr] {
					ips = append(ips, ipStr)
					uniqueIPs[ipStr] = true
					fmt.Printf("域名 %s 解析到 IP: %s\n", d, ipStr)
				}
			}
			mu.Unlock()
		}(domain)
	}

	wg.Wait()
	fmt.Printf("解析到 %d 个唯一IP\n", len(ips))
	return ips
}

// performPortScan 执行端口扫描
func (h *InfoGatheringHandler) performPortScan(ips []string) []string {
	fmt.Printf("正在扫描 %d 个IP的端口\n", len(ips))
	timeout := 3 * time.Second
	tcpDialer, proxyDecision, err := utils.NewManagedTCPDialer(nil, utils.ManagedTCPDialOptions{
		TrafficClass: utils.ProxyClassTargetProbe,
		Module:       "信息收集端口扫描",
		Timeout:      timeout,
	})
	if err != nil {
		fmt.Printf("⚠️ %v\n", err)
		return nil
	}
	if proxyDecision.UseProxy {
		fmt.Printf("🌐 信息收集端口扫描使用代理 TCP CONNECT: %s\n", utils.RedactProxyURL(proxyDecision.ProxyURL))
	}

	openPorts := []string{}
	var mu sync.Mutex
	var wg sync.WaitGroup

	// 常用端口列表
	commonPorts := []int{21, 22, 23, 25, 53, 80, 110, 143, 443, 993, 995, 8080, 8443, 3389, 1433, 3306, 5432, 6379, 27017}

	// 并发扫描端口
	for _, ip := range ips {
		for _, port := range commonPorts {
			wg.Add(1)
			go func(targetIP string, targetPort int) {
				defer wg.Done()

				// 尝试连接端口
				dialCtx, cancel := context.WithTimeout(context.Background(), timeout)
				conn, err := tcpDialer.DialContext(dialCtx, "tcp", net.JoinHostPort(targetIP, strconv.Itoa(targetPort)))
				cancel()
				if err == nil {
					conn.Close()
					mu.Lock()
					portInfo := fmt.Sprintf("%s:%d", targetIP, targetPort)
					openPorts = append(openPorts, portInfo)
					fmt.Printf("发现开放端口: %s\n", portInfo)
					mu.Unlock()
				}
			}(ip, port)
		}
	}

	wg.Wait()
	fmt.Printf("发现 %d 个开放端口\n", len(openPorts))
	return openPorts
}

// performFingerprinting 执行指纹识别
func (h *InfoGatheringHandler) performFingerprinting(domain string, subdomains []string) []string {
	fmt.Printf("正在进行指纹识别\n")

	fingerprints := []string{}
	var mu sync.Mutex
	var wg sync.WaitGroup

	client, err := utils.CreateManagedHTTPClient(5*time.Second, utils.ManagedTransportOptions{
		TrafficClass: utils.ProxyClassFingerprint,
	})
	if err != nil {
		fmt.Printf("⚠️ 指纹识别代理初始化失败: %v\n", err)
		return fingerprints
	}

	allDomains := append([]string{domain}, subdomains...)

	for _, d := range allDomains {
		wg.Add(1)
		go func(targetDomain string) {
			defer wg.Done()

			// 尝试HTTP和HTTPS
			protocols := []string{"http", "https"}

			for _, protocol := range protocols {
				url := fmt.Sprintf("%s://%s", protocol, targetDomain)

				resp, err := client.Get(url)
				if err != nil {
					continue
				}
				resp.Body.Close()

				// 收集指纹信息
				fingerprint := fmt.Sprintf("%s [%d]", url, resp.StatusCode)

				// 检查服务器信息
				if server := resp.Header.Get("Server"); server != "" {
					fingerprint += fmt.Sprintf(" Server: %s", server)
				}

				// 检查X-Powered-By
				if poweredBy := resp.Header.Get("X-Powered-By"); poweredBy != "" {
					fingerprint += fmt.Sprintf(" PoweredBy: %s", poweredBy)
				}

				// 检查Content-Type
				if contentType := resp.Header.Get("Content-Type"); contentType != "" {
					fingerprint += fmt.Sprintf(" Content-Type: %s", contentType)
				}

				mu.Lock()
				fingerprints = append(fingerprints, fingerprint)
				fmt.Printf("识别到指纹: %s\n", fingerprint)
				mu.Unlock()
			}
		}(d)
	}

	wg.Wait()
	fmt.Printf("识别到 %d 个指纹\n", len(fingerprints))
	return fingerprints
}

// performURLCollection 执行URL收集
func (h *InfoGatheringHandler) performURLCollection(domain string, subdomains []string) []string {
	fmt.Printf("正在收集URL\n")

	urls := []string{}
	var mu sync.Mutex
	var wg sync.WaitGroup

	client, err := utils.CreateManagedHTTPClient(3*time.Second, utils.ManagedTransportOptions{
		TrafficClass: utils.ProxyClassTargetProbe,
	})
	if err != nil {
		fmt.Printf("⚠️ URL收集代理初始化失败: %v\n", err)
		return urls
	}

	allDomains := append([]string{domain}, subdomains...)

	for _, d := range allDomains {
		wg.Add(1)
		go func(targetDomain string) {
			defer wg.Done()

			// 尝试常见的URL路径
			commonPaths := []string{
				"", "/admin", "/login", "/api", "/api/v1", "/admin/login",
				"/wp-admin", "/phpmyadmin", "/manager", "/test", "/dev",
				"/dashboard", "/panel", "/control", "/config", "/backup",
				"/robots.txt", "/sitemap.xml", "/.well-known/security.txt",
			}

			protocols := []string{"http", "https"}

			for _, protocol := range protocols {
				for _, path := range commonPaths {
					url := fmt.Sprintf("%s://%s%s", protocol, targetDomain, path)

					resp, err := client.Get(url)
					if err == nil && resp.StatusCode < 500 {
						mu.Lock()
						urls = append(urls, fmt.Sprintf("%s [%d]", url, resp.StatusCode))
						mu.Unlock()
						resp.Body.Close()
					}
				}
			}
		}(d)
	}

	wg.Wait()
	fmt.Printf("收集到 %d 个URL\n", len(urls))
	return urls
}
