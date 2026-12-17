package api

import (
	"encoding/json"
	"net/http"
	"strconv"

	"yokantest2/internal/models"
	"yokantest2/internal/taskqueue"

	"github.com/gin-gonic/gin"
	"github.com/hibiken/asynq"
	"gorm.io/gorm"
)

// AsyncTaskHandler 统一异步任务状态查询处理器
type AsyncTaskHandler struct {
	DB         *gorm.DB
	Inspector  *asynq.Inspector
	taskClient taskqueue.TaskEnqueuer
}

// NewAsyncTaskHandler 创建异步任务处理器
func NewAsyncTaskHandler(db *gorm.DB, redisOpt asynq.RedisClientOpt, taskClient ...taskqueue.TaskEnqueuer) *AsyncTaskHandler {
	var enqueuer taskqueue.TaskEnqueuer
	if len(taskClient) > 0 {
		enqueuer = taskClient[0]
	}
	return &AsyncTaskHandler{
		DB:         db,
		Inspector:  asynq.NewInspector(redisOpt),
		taskClient: enqueuer,
	}
}

func (h *AsyncTaskHandler) reconcileFileLeakTaskRuntimeIfNeeded(taskID string, taskType string, status string, metrics map[string]string) bool {
	if h == nil || h.DB == nil || taskID == "" {
		return false
	}
	if taskType == "" && metrics != nil {
		taskType = metrics["type"]
	}
	metricStatus := ""
	if metrics != nil {
		metricStatus = metrics["status"]
	}
	if taskType != taskqueue.TypeFileLeakScan || (!isActiveFileLeakTaskStatus(status) && !isActiveFileLeakTaskStatus(metricStatus)) {
		return false
	}
	tid, err := strconv.ParseUint(taskID, 10, 64)
	if err != nil || tid == 0 {
		return false
	}
	var task models.FileLeakScanTask
	if err := h.DB.First(&task, uint(tid)).Error; err != nil {
		return false
	}
	return (&FileLeakHandler{db: h.DB, taskClient: h.taskClient}).reconcileFileLeakTaskRuntime(&task)
}

// GetTaskStatus 查询任务状态（先查 Redis，fallback DB）
// 支持 ?since=N 参数获取增量结果（从第 N 条开始）
func (h *AsyncTaskHandler) GetTaskStatus(c *gin.Context) {
	taskID := c.Param("task_id")
	if taskID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"success": false, "message": "缺少 task_id"})
		return
	}

	// 解析 since 参数（增量偏移量）
	sinceStr := c.DefaultQuery("since", "0")
	since, _ := strconv.ParseInt(sinceStr, 10, 64)
	eventsSinceStr := c.DefaultQuery("events_since", "0")
	eventsSince, _ := strconv.ParseInt(eventsSinceStr, 10, 64)
	partialLimitStr := c.DefaultQuery("partial_limit", "200")
	partialLimit, _ := strconv.ParseInt(partialLimitStr, 10, 64)
	if partialLimit <= 0 {
		partialLimit = 200
	}
	if partialLimit > 500 {
		partialLimit = 500
	}

	// 1. 先查 Redis（快速路径，适合运行中的任务）
	info, err := taskqueue.GetTaskStatus(taskID)
	if err == nil && info != nil {
		metrics, _ := taskqueue.GetTaskMetrics(taskID)
		if h.reconcileFileLeakTaskRuntimeIfNeeded(taskID, info.Type, info.Status, metrics) {
			if refreshed, refreshErr := taskqueue.GetTaskStatus(taskID); refreshErr == nil && refreshed != nil {
				info = refreshed
			}
			metrics, _ = taskqueue.GetTaskMetrics(taskID)
		}
		resp := gin.H{
			"success":  true,
			"task_id":  info.TaskID,
			"type":     info.Type,
			"status":   info.Status,
			"progress": info.Progress,
			"message":  info.Message,
		}

		// 🔥 附带增量结果
		partials, total, _ := taskqueue.GetPartialResultsLimited(taskID, since, partialLimit)
		if len(partials) > 0 {
			resp["partial_results"] = partials
		}
		resp["partial_total"] = total
		events, eventTotal, _ := taskqueue.GetTaskEvents(taskID, eventsSince, 200)
		if len(events) > 0 {
			resp["events"] = events
		}
		resp["event_total"] = eventTotal
		if len(metrics) > 0 {
			resp["metrics"] = metrics
		}

		c.JSON(http.StatusOK, resp)
		return
	}

	// 2. Fallback 到 DB
	var task models.AsyncTask
	if err := h.DB.Where("id = ?", taskID).First(&task).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"success": false, "message": "任务不存在"})
		return
	}

	resp := gin.H{
		"success":      true,
		"task_id":      task.ID,
		"type":         task.Type,
		"status":       task.Status,
		"progress":     task.Progress,
		"message":      task.Message,
		"error":        task.Error,
		"created_at":   task.CreatedAt,
		"started_at":   task.StartedAt,
		"completed_at": task.CompletedAt,
	}
	if task.Result != "" {
		var result interface{}
		if err := json.Unmarshal([]byte(task.Result), &result); err == nil {
			resp["result"] = result
		}
	}
	events, eventTotal, _ := taskqueue.GetTaskEvents(taskID, eventsSince, 200)
	if len(events) > 0 {
		resp["events"] = events
	}
	resp["event_total"] = eventTotal
	c.JSON(http.StatusOK, resp)
}

// GetTaskRuntime 查询任务运行日志/心跳/指标，不要求任务一定存在于 AsyncTask 表。
// 文件泄漏这类使用自有任务表的工具也可复用该接口。
func (h *AsyncTaskHandler) GetTaskRuntime(c *gin.Context) {
	taskID := c.Param("task_id")
	if taskID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"success": false, "message": "缺少 task_id"})
		return
	}

	eventsSinceStr := c.DefaultQuery("events_since", "0")
	eventsSince, _ := strconv.ParseInt(eventsSinceStr, 10, 64)
	limitStr := c.DefaultQuery("limit", "200")
	limit, _ := strconv.ParseInt(limitStr, 10, 64)
	if limit <= 0 {
		limit = 200
	}
	if limit > 500 {
		limit = 500
	}

	resp := gin.H{
		"success": true,
		"task_id": taskID,
	}
	var info *taskqueue.TaskStatusInfo
	if fetched, err := taskqueue.GetTaskStatus(taskID); err == nil && fetched != nil {
		info = fetched
	}
	metrics, metricsErr := taskqueue.GetTaskMetrics(taskID)
	taskType := ""
	taskStatus := ""
	if info != nil {
		taskType = info.Type
		taskStatus = info.Status
	}
	if h.reconcileFileLeakTaskRuntimeIfNeeded(taskID, taskType, taskStatus, metrics) {
		if refreshed, refreshErr := taskqueue.GetTaskStatus(taskID); refreshErr == nil && refreshed != nil {
			info = refreshed
		}
		metrics, metricsErr = taskqueue.GetTaskMetrics(taskID)
	}
	if info != nil {
		resp["type"] = info.Type
		resp["status"] = info.Status
		resp["progress"] = info.Progress
		resp["message"] = info.Message
	}
	if metricsErr == nil && len(metrics) > 0 {
		resp["metrics"] = metrics
	}
	events, eventTotal, err := taskqueue.GetTaskEvents(taskID, eventsSince, limit)
	if err == nil {
		resp["events"] = events
		resp["event_total"] = eventTotal
	} else {
		resp["events"] = []json.RawMessage{}
		resp["event_total"] = eventsSince
		resp["event_error"] = err.Error()
	}
	c.JSON(http.StatusOK, resp)
}

// GetTaskResult 获取任务结果
func (h *AsyncTaskHandler) GetTaskResult(c *gin.Context) {
	taskID := c.Param("task_id")
	if taskID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"success": false, "message": "缺少 task_id"})
		return
	}

	// 1. 先查 Redis
	result, err := taskqueue.GetTaskResult(taskID)
	if err == nil && result != nil {
		c.Data(http.StatusOK, "application/json", result)
		return
	}

	// 2. Fallback 到 DB
	var task models.AsyncTask
	if err := h.DB.Where("id = ?", taskID).First(&task).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"success": false, "message": "任务不存在"})
		return
	}

	if task.Status != "completed" {
		c.JSON(http.StatusOK, gin.H{
			"success": false,
			"message": "任务尚未完成",
			"status":  task.Status,
		})
		return
	}

	c.Data(http.StatusOK, "application/json", []byte(task.Result))
}

// CancelTask 取消任务
func (h *AsyncTaskHandler) CancelTask(c *gin.Context) {
	taskID := c.Param("task_id")
	if taskID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"success": false, "message": "缺少 task_id"})
		return
	}

	// 通过 asynq Inspector 取消
	if err := h.Inspector.CancelProcessing(taskID); err != nil {
		// 即使 asynq 取消失败，也更新 DB 状态
		h.DB.Model(&models.AsyncTask{}).Where("id = ?", taskID).
			Updates(map[string]interface{}{"status": "cancelled"})
		taskqueue.SetTaskStatus(taskID, "", "cancelled", 0, "用户取消")
	}

	// 更新 DB
	h.DB.Model(&models.AsyncTask{}).Where("id = ?", taskID).
		Updates(map[string]interface{}{"status": "cancelled"})
	taskqueue.SetTaskStatus(taskID, "", "cancelled", 0, "用户取消")

	c.JSON(http.StatusOK, gin.H{"success": true, "message": "任务已取消"})
}
