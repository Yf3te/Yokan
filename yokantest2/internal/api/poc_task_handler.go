package api

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"yokantest2/internal/models"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// POCTaskHandler POC任务处理器
type POCTaskHandler struct {
	DB          *gorm.DB
	TaskManager *POCTaskManager
}

// NewPOCTaskHandler 创建处理器
func NewPOCTaskHandler(db *gorm.DB, taskManager *POCTaskManager) *POCTaskHandler {
	return &POCTaskHandler{
		DB:          db,
		TaskManager: taskManager,
	}
}

// SubmitTaskRequest 提交任务请求
type SubmitTaskRequest struct {
	TaskName            string `json:"task_name"`
	Target              string `json:"target" binding:"required"`
	POCIDs              []uint `json:"poc_ids"`
	SeverityFilter      string `json:"severity"`
	NucleiToolName      string `json:"nuclei_tool_name"`
	FingerprintResultID uint   `json:"fingerprint_result_id"`
	TaskKind            string `json:"task_kind"`
	POCContent          string `json:"poc_content"`
	ScanParams          any    `json:"scan_params"`
}

// SubmitTask 提交扫描任务
func (h *POCTaskHandler) SubmitTask(c *gin.Context) {
	var req SubmitTaskRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "参数错误",
			"error":   err.Error(),
		})
		return
	}

	// 默认值
	if req.NucleiToolName == "" {
		req.NucleiToolName = "nuclei"
	}
	if req.TaskName == "" {
		req.TaskName = fmt.Sprintf("POC扫描-%s", time.Now().Format("20060102-150405"))
	}
	if req.TaskKind == "" {
		if strings.TrimSpace(req.POCContent) != "" {
			req.TaskKind = "custom_poc_test"
		} else {
			req.TaskKind = "poc_scan"
		}
	}
	if req.TaskKind != "custom_poc_test" && len(req.POCIDs) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "POC ID列表不能为空",
		})
		return
	}
	if req.TaskKind == "custom_poc_test" && strings.TrimSpace(req.POCContent) == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "自定义POC内容不能为空",
		})
		return
	}

	// 转换POC IDs为JSON
	pocIDsJSON, _ := json.Marshal(req.POCIDs)
	scanParamsJSON, _ := json.Marshal(req.ScanParams)

	// 创建任务
	task := &models.POCScanTask{
		TaskName:            req.TaskName,
		TaskKind:            req.TaskKind,
		Target:              req.Target,
		POCIDs:              string(pocIDsJSON),
		POCCount:            len(req.POCIDs),
		SeverityFilter:      req.SeverityFilter,
		NucleiToolName:      req.NucleiToolName,
		FingerprintResultID: req.FingerprintResultID,
		CustomPOC:           req.POCContent,
		ScanParams:          string(scanParamsJSON),
		Status:              "pending",
		Progress:            0,
	}

	// 提交任务
	if err := h.TaskManager.SubmitTask(task); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "提交任务失败",
			"error":   err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "任务已提交",
		"data": gin.H{
			"task_id":   task.ID,
			"task_name": task.TaskName,
			"status":    task.Status,
		},
	})
}

// GetTask 获取任务详情
func (h *POCTaskHandler) GetTask(c *gin.Context) {
	taskID, err := strconv.ParseUint(c.Param("id"), 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "无效的任务ID",
		})
		return
	}

	task, err := h.TaskManager.GetTask(uint(taskID))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{
			"success": false,
			"message": "任务不存在",
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data":    task,
	})
}

// ListTasks 获取任务列表
func (h *POCTaskHandler) ListTasks(c *gin.Context) {
	status := c.Query("status")
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "20"))

	if page < 1 {
		page = 1
	}
	if pageSize < 1 || pageSize > 100 {
		pageSize = 20
	}

	offset := (page - 1) * pageSize

	tasks, total, err := h.TaskManager.ListTasks(status, pageSize, offset)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "查询任务列表失败",
			"error":   err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data": gin.H{
			"tasks":     tasks,
			"total":     total,
			"page":      page,
			"page_size": pageSize,
		},
	})
}

// CancelTask 取消任务
func (h *POCTaskHandler) CancelTask(c *gin.Context) {
	taskID, err := strconv.ParseUint(c.Param("id"), 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "无效的任务ID",
		})
		return
	}

	if err := h.TaskManager.CancelTask(uint(taskID)); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "取消任务失败",
			"error":   err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "任务已取消",
	})
}

// GetTaskProgress 获取任务进度（SSE）
func (h *POCTaskHandler) GetTaskProgress(c *gin.Context) {
	taskID, err := strconv.ParseUint(c.Param("id"), 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "无效的任务ID",
		})
		return
	}

	// 设置SSE headers
	c.Writer.Header().Set("Content-Type", "text/event-stream")
	c.Writer.Header().Set("Cache-Control", "no-cache")
	c.Writer.Header().Set("Connection", "keep-alive")
	c.Writer.Header().Set("X-Accel-Buffering", "no")

	// 获取任务
	task, err := h.TaskManager.GetTask(uint(taskID))
	if err != nil {
		c.SSEvent("error", gin.H{"message": "任务不存在"})
		return
	}

	// 发送初始状态
	sendTaskUpdate := func(t *models.POCScanTask) {
		data := gin.H{
			"task_id":       t.ID,
			"task_kind":     t.TaskKind,
			"status":        t.Status,
			"progress":      t.Progress,
			"vuln_count":    t.VulnCount,
			"total_results": t.TotalResults,
			"error_message": t.ErrorMessage,
		}
		if t.ParsedResults != "" {
			var parsed map[string]interface{}
			if err := json.Unmarshal([]byte(t.ParsedResults), &parsed); err == nil {
				data["result"] = parsed
				if scanResults, ok := parsed["scan_results"]; ok {
					data["scan_results"] = scanResults
				}
				if vulnerabilities, ok := parsed["vulnerabilities"]; ok {
					data["vulnerabilities"] = vulnerabilities
				}
			}
		}

		if t.StartTime != nil {
			data["start_time"] = t.StartTime.Format(time.RFC3339)
		}
		if t.EndTime != nil {
			data["end_time"] = t.EndTime.Format(time.RFC3339)
		}

		c.SSEvent("progress", data)
		c.Writer.Flush()
	}

	// 发送当前状态
	sendTaskUpdate(task)

	// 如果任务已完成，直接返回
	if task.Status == "completed" || task.Status == "failed" || task.Status == "cancelled" {
		c.SSEvent("done", gin.H{"task_id": task.ID})
		return
	}

	// 注册进度回调
	progressChan := make(chan *models.POCScanTask, 10)
	callback := func(t *models.POCScanTask) {
		select {
		case progressChan <- t:
		default:
		}
	}

	h.TaskManager.RegisterProgressCallback(uint(taskID), callback)
	defer h.TaskManager.UnregisterProgressCallback(uint(taskID))

	// 持续推送进度
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-c.Request.Context().Done():
			// 客户端断开连接
			return

		case updatedTask := <-progressChan:
			// 收到进度更新
			sendTaskUpdate(updatedTask)

			// 如果任务完成，发送done事件并退出
			if updatedTask.Status == "completed" || updatedTask.Status == "failed" || updatedTask.Status == "cancelled" {
				c.SSEvent("done", gin.H{"task_id": updatedTask.ID})
				c.Writer.Flush()
				return
			}

		case <-ticker.C:
			// 定期查询任务状态（防止遗漏）
			currentTask, err := h.TaskManager.GetTask(uint(taskID))
			if err != nil {
				// 🔥 任务不存在，发送错误并关闭连接
				log.Printf("⚠️ 任务[%d] 不存在，关闭SSE连接", taskID)
				c.SSEvent("error", gin.H{"message": "任务不存在或已被删除"})
				c.Writer.Flush()
				return
			}

			sendTaskUpdate(currentTask)

			if currentTask.Status == "completed" || currentTask.Status == "failed" || currentTask.Status == "cancelled" {
				c.SSEvent("done", gin.H{"task_id": currentTask.ID})
				c.Writer.Flush()
				return
			}
		}
	}
}

// GetTaskResult 获取任务结果
func (h *POCTaskHandler) GetTaskResult(c *gin.Context) {
	taskID, err := strconv.ParseUint(c.Param("id"), 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "无效的任务ID",
		})
		return
	}

	task, err := h.TaskManager.GetTask(uint(taskID))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{
			"success": false,
			"message": "任务不存在",
		})
		return
	}

	// 解析结果
	var parsedResults map[string]interface{}
	if task.ParsedResults != "" {
		json.Unmarshal([]byte(task.ParsedResults), &parsedResults)
	}

	// 🔥 修复：统一字段名为 "result"，同时保留完整任务信息
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data": gin.H{
			"task":   task,
			"result": parsedResults, // 前端期待的字段名
		},
	})
}

// DeleteTask 删除任务
func (h *POCTaskHandler) DeleteTask(c *gin.Context) {
	taskID, err := strconv.ParseUint(c.Param("id"), 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"message": "无效的任务ID",
		})
		return
	}

	// 软删除任务
	if err := h.DB.Delete(&models.POCScanTask{}, uint(taskID)).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"success": false,
			"message": "删除任务失败",
			"error":   err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "任务删除成功",
	})
}
