package api

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"yokantest2/internal/models"
	"yokantest2/internal/taskqueue"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/hibiken/asynq"
	"gorm.io/gorm"
)

type ExternalToolExecutionHandler struct {
	DB              *gorm.DB
	UnifiedExecutor *UnifiedToolExecutor
	TaskClient      taskqueue.TaskEnqueuer
}

func NewExternalToolExecutionHandler(db *gorm.DB, executor *UnifiedToolExecutor, enqueuer ...taskqueue.TaskEnqueuer) *ExternalToolExecutionHandler {
	handler := &ExternalToolExecutionHandler{
		DB:              db,
		UnifiedExecutor: executor,
	}
	if len(enqueuer) > 0 {
		handler.TaskClient = enqueuer[0]
	}
	return handler
}

type ExternalToolExecuteRequest struct {
	ToolName       string      `json:"tool_name"`
	ToolID         uint        `json:"tool_id"`
	Command        string      `json:"command"`
	Args           []string    `json:"args"`
	Timeout        interface{} `json:"timeout"`
	Input          interface{} `json:"input"`
	Domains        interface{} `json:"domains"`
	URLs           interface{} `json:"urls"`
	Targets        interface{} `json:"targets"`
	IPs            interface{} `json:"ips"`
	Hosts          interface{} `json:"hosts"`
	FileFormat     string      `json:"file_format"`
	ExtractColumn  string      `json:"extract_column"`
	ExtractRegex   string      `json:"extract_regex"`
	OutputFilePath string      `json:"output_file_path"`
	FastOutput     bool        `json:"fast_output"`
	OutputLimit    int         `json:"output_limit"`
	SessionID      string      `json:"_session_id"`
}

func (req ExternalToolExecuteRequest) toParams() map[string]interface{} {
	params := make(map[string]interface{})
	if req.Command != "" {
		params["command"] = req.Command
	} else if len(req.Args) > 0 {
		params["args"] = req.Args
	}
	if req.Timeout != nil {
		params["timeout"] = req.Timeout
	}
	if req.Input != nil {
		params["input"] = req.Input
	} else if req.Domains != nil {
		params["domains"] = req.Domains
	} else if req.URLs != nil {
		params["urls"] = req.URLs
	} else if req.Targets != nil {
		params["targets"] = req.Targets
	} else if req.IPs != nil {
		params["ips"] = req.IPs
	} else if req.Hosts != nil {
		params["hosts"] = req.Hosts
	}
	if req.FileFormat != "" {
		params["file_format"] = req.FileFormat
	}
	if req.ExtractColumn != "" {
		params["extract_column"] = req.ExtractColumn
	}
	if req.ExtractRegex != "" {
		params["extract_regex"] = req.ExtractRegex
	}
	if req.OutputFilePath != "" {
		params["output_file_path"] = req.OutputFilePath
	}
	if req.FastOutput {
		params["_debug_fast_output"] = true
	}
	if req.OutputLimit > 0 {
		params["_debug_output_limit"] = req.OutputLimit
	}
	if req.SessionID != "" {
		params["_session_id"] = req.SessionID
	}
	return params
}

func isExternalExecutionType(executionType string) bool {
	switch strings.ToLower(strings.TrimSpace(executionType)) {
	case "external", "external_command", "binary", "exe":
		return true
	default:
		return false
	}
}

func (h *ExternalToolExecutionHandler) resolveExternalTool(toolName string, toolID uint) (*models.Tool, error) {
	if toolName == "" && toolID == 0 {
		return nil, fmt.Errorf("工具标识不能为空")
	}
	var tool models.Tool
	var err error
	if toolID > 0 {
		err = h.DB.Where("id = ? AND enabled = ?", toolID, true).First(&tool).Error
	} else {
		err = h.DB.Where("LOWER(name) = LOWER(?) AND enabled = ?", toolName, true).First(&tool).Error
	}
	if err != nil {
		return nil, fmt.Errorf("未找到工具: %s (ID: %d): %w", toolName, toolID, err)
	}
	if !isExternalExecutionType(tool.ExecutionType) {
		return nil, fmt.Errorf("工具 %s 不是外部工具类型 (当前类型: %s)", tool.Name, tool.ExecutionType)
	}
	return &tool, nil
}

func compactExternalToolResult(result map[string]interface{}, params map[string]interface{}, duration time.Duration, tool *models.Tool) map[string]interface{} {
	output, _ := result["output"].(string)
	upstreamTruncated, _ := result["output_truncated"].(bool)
	limitedOutput, truncated, totalBytes := truncateExternalOutput(output, externalDebugOutputLimit(params), upstreamTruncated)
	success := true
	if resultSuccess, ok := result["success"].(bool); ok {
		success = resultSuccess
	}
	message, _ := result["message"].(string)
	if message == "" {
		if success {
			message = "外部工具执行完成"
		} else {
			message = "外部工具执行失败"
		}
	}

	return map[string]interface{}{
		"success":            success,
		"message":            message,
		"output":             limitedOutput,
		"command":            result["command"],
		"data":               result["data"],
		"error":              result["error"],
		"error_details":      result["error_details"],
		"execution_time":     duration.Seconds(),
		"output_truncated":   truncated,
		"output_total_bytes": totalBytes,
		"tool":               gin.H{"id": tool.ID, "name": tool.Name, "type": tool.ExecutionType},
	}
}

func (h *ExternalToolExecutionHandler) ExecuteExternalToolOnly(c *gin.Context) {
	var req ExternalToolExecuteRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"success": false, "message": "请求参数错误", "error": err.Error()})
		return
	}
	log.Printf("🌍 [外部工具执行] 收到请求: ToolName=%s, ToolID=%d", req.ToolName, req.ToolID)
	if req.ToolName == "" && req.ToolID == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"success": false, "message": "必须提供 tool_name 或 tool_id", "error": "工具标识不能为空"})
		return
	}
	tool, err := h.resolveExternalTool(req.ToolName, req.ToolID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"success": false, "message": "未找到可用外部工具", "error": err.Error()})
		return
	}
	log.Printf("✅ [外部工具执行] 找到工具: %s (ID: %d, Type: %s)", tool.Name, tool.ID, tool.ExecutionType)
	params := req.toParams()
	start := time.Now()
	log.Printf("🚀 [外部工具执行] 开始执行: %s", tool.Name)
	result, err := h.UnifiedExecutor.ExecuteExternalTool(tool, params)
	if err != nil {
		log.Printf("❌ [外部工具执行] 执行失败: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"success": false, "message": fmt.Sprintf("工具执行失败: %v", err), "error": err.Error(), "tool": tool.Name})
		return
	}
	duration := time.Since(start)
	log.Printf("✅ [外部工具执行] 执行完成: %s (耗时: %.2fs)", tool.Name, duration.Seconds())
	success := true
	if resultSuccess, ok := result["success"].(bool); ok {
		success = resultSuccess
	}
	response := compactExternalToolResult(result, params, duration, tool)
	response["success"] = success
	c.JSON(http.StatusOK, response)
}

func (h *ExternalToolExecutionHandler) ExecuteExternalToolAsync(c *gin.Context) {
	var req ExternalToolExecuteRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"success": false, "message": "请求参数错误", "error": err.Error()})
		return
	}
	if h.TaskClient == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"success": false, "message": "异步任务队列不可用"})
		return
	}

	tool, err := h.resolveExternalTool(req.ToolName, req.ToolID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"success": false, "message": "未找到可用外部工具", "error": err.Error()})
		return
	}

	params := req.toParams()
	params["_debug_fast_output"] = true
	if req.OutputLimit > 0 {
		params["_debug_output_limit"] = req.OutputLimit
	}

	taskID := uuid.New().String()
	payload := taskqueue.ExternalToolExecutePayload{
		TaskID:      taskID,
		ToolID:      tool.ID,
		ToolName:    tool.Name,
		Params:      params,
		FastOutput:  true,
		OutputLimit: externalDebugOutputLimit(params),
	}
	payloadJSON, _ := json.Marshal(payload)

	if h.DB != nil {
		h.DB.Create(&models.AsyncTask{
			ID:      taskID,
			Type:    taskqueue.TypeExternalToolExecute,
			Status:  "pending",
			Message: "等待执行",
			Payload: string(payloadJSON),
		})
	}

	timeout := resolveExternalToolTimeout(tool, params, true) + 2*time.Minute
	if _, err := h.TaskClient.EnqueueTask(taskqueue.TypeExternalToolExecute, payloadJSON,
		asynq.TaskID(taskID),
		asynq.MaxRetry(0),
		asynq.Timeout(timeout),
		asynq.Queue("low"),
	); err != nil {
		taskqueue.SetTaskStatus(taskID, taskqueue.TypeExternalToolExecute, "failed", 0, "任务入队失败")
		if h.DB != nil {
			h.DB.Model(&models.AsyncTask{}).Where("id = ?", taskID).Updates(map[string]interface{}{
				"status": "failed",
				"error":  err.Error(),
			})
		}
		c.JSON(http.StatusInternalServerError, gin.H{"success": false, "message": "任务入队失败", "error": err.Error()})
		return
	}

	taskqueue.SetTaskStatus(taskID, taskqueue.TypeExternalToolExecute, "pending", 0, "等待执行")
	taskqueue.SetTaskMetrics(taskID, map[string]interface{}{
		"status":       "pending",
		"tool_id":      tool.ID,
		"tool_name":    tool.Name,
		"output_limit": payload.OutputLimit,
	})

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": fmt.Sprintf("外部工具任务已提交: %s", tool.Name),
		"task_id": taskID,
		"tool":    gin.H{"id": tool.ID, "name": tool.Name, "type": tool.ExecutionType},
	})
}

func (h *ExternalToolExecutionHandler) ProcessTask(ctx context.Context, t *asynq.Task) error {
	var p taskqueue.ExternalToolExecutePayload
	if err := json.Unmarshal(t.Payload(), &p); err != nil {
		return fmt.Errorf("解析外部工具任务载荷失败: %w", err)
	}

	tool, err := h.resolveExternalTool(p.ToolName, p.ToolID)
	if err != nil {
		h.markTaskFailed(p.TaskID, err)
		return err
	}

	params := p.Params
	if params == nil {
		params = make(map[string]interface{})
	}
	if p.FastOutput {
		params["_debug_fast_output"] = true
	}
	if p.OutputLimit > 0 {
		params["_debug_output_limit"] = p.OutputLimit
	}

	start := time.Now()
	taskqueue.SetTaskStatus(p.TaskID, taskqueue.TypeExternalToolExecute, "running", 10, "外部工具执行中")
	taskqueue.AppendTaskEvent(p.TaskID, "log", "info", "external-tool", fmt.Sprintf("开始执行：%s", tool.Name), map[string]interface{}{
		"tool_id":   tool.ID,
		"tool_name": tool.Name,
	})
	taskqueue.SetTaskMetrics(p.TaskID, map[string]interface{}{
		"status":     "running",
		"tool_id":    tool.ID,
		"tool_name":  tool.Name,
		"started_at": start.UnixMilli(),
	})
	if h.DB != nil {
		now := time.Now()
		h.DB.Model(&models.AsyncTask{}).Where("id = ?", p.TaskID).Updates(map[string]interface{}{
			"status":     "running",
			"progress":   10,
			"message":    "外部工具执行中",
			"started_at": now,
		})
	}

	select {
	case <-ctx.Done():
		err := fmt.Errorf("任务已取消: %w", ctx.Err())
		h.markTaskFailed(p.TaskID, err)
		return err
	default:
	}

	result, err := h.UnifiedExecutor.ExecuteExternalTool(tool, params)
	duration := time.Since(start)
	if err != nil {
		h.markTaskFailed(p.TaskID, err)
		return err
	}

	compact := compactExternalToolResult(result, params, duration, tool)
	resultJSON, _ := json.Marshal(compact)
	taskqueue.SetTaskResult(p.TaskID, compact)
	taskqueue.SetTaskStatus(p.TaskID, taskqueue.TypeExternalToolExecute, "completed", 100, "外部工具执行完成")
	taskqueue.AppendTaskEvent(p.TaskID, "log", "info", "external-tool", fmt.Sprintf("执行完成：%s", tool.Name), map[string]interface{}{
		"duration_ms": duration.Milliseconds(),
	})
	taskqueue.SetTaskMetrics(p.TaskID, map[string]interface{}{
		"status":       "completed",
		"progress":     100,
		"duration_ms":  duration.Milliseconds(),
		"output_bytes": compact["output_total_bytes"],
	})
	if h.DB != nil {
		completedAt := time.Now()
		h.DB.Model(&models.AsyncTask{}).Where("id = ?", p.TaskID).Updates(map[string]interface{}{
			"status":       "completed",
			"progress":     100,
			"message":      "外部工具执行完成",
			"result":       string(resultJSON),
			"completed_at": completedAt,
		})
	}
	return nil
}

func (h *ExternalToolExecutionHandler) markTaskFailed(taskID string, err error) {
	if taskID == "" {
		return
	}
	message := err.Error()
	taskqueue.SetTaskStatus(taskID, taskqueue.TypeExternalToolExecute, "failed", 0, message)
	taskqueue.AppendTaskEvent(taskID, "log", "error", "external-tool", message, nil)
	if h.DB != nil {
		h.DB.Model(&models.AsyncTask{}).Where("id = ?", taskID).Updates(map[string]interface{}{
			"status":  "failed",
			"message": message,
			"error":   message,
		})
	}
}

func (h *ExternalToolExecutionHandler) GetExternalToolInfo(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"success": true, "message": "外部工具执行API说明", "api_info": gin.H{"endpoint": "POST /api/v1/tools/execute-external", "description": "专门用于执行外部工具（exe/python/java等），不处理内部工具", "required_params": gin.H{"tool_identifier": "tool_name (字符串) 或 tool_id (数字) 二选一", "command_params": "command (字符串) 或 args (数组) 二选一"}, "optional_params": gin.H{"input_data": gin.H{"input": "通用输入数据（字符串或数组）", "domains": "域名列表", "urls": "URL列表", "targets": "目标列表", "ips": "IP列表", "hosts": "主机列表"}, "file_parsing": gin.H{"file_format": "文件格式（csv/json/txt）", "extract_column": "提取列号（如：1, 2, 3）", "extract_regex": "提取正则表达式", "output_file_path": "输出文件路径"}, "session_management": gin.H{"_session_id": "会话ID（用于临时文件管理）"}}, "example_request": gin.H{"tool_name": "windfire", "command": "-u {value} -o output.csv", "input": "example.com", "file_format": "csv", "extract_column": "1"}}})
}
