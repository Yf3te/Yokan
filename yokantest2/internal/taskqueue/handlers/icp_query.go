package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"yokantest2/internal/models"
	"yokantest2/internal/services"
	"yokantest2/internal/taskqueue"

	"github.com/hibiken/asynq"
	"gorm.io/gorm"
)

// ICPQueryHandler ICP备案查询 Worker
type ICPQueryHandler struct {
	DB *gorm.DB
}

func NewICPQueryHandler(db *gorm.DB) *ICPQueryHandler {
	return &ICPQueryHandler{DB: db}
}

func (h *ICPQueryHandler) ProcessTask(ctx context.Context, t *asynq.Task) error {
	var p taskqueue.ICPQueryPayload
	if err := json.Unmarshal(t.Payload(), &p); err != nil {
		return fmt.Errorf("解析载荷失败: %w", err)
	}

	var req struct {
		Query     string `json:"query"`
		QueryType string `json:"query_type"`
	}
	if err := json.Unmarshal(p.RawRequest, &req); err != nil {
		return fmt.Errorf("解析请求失败: %w", err)
	}

	fmt.Printf("🔍 [Worker] ICP查询开始: task=%s query=%s\n", p.TaskID, req.Query)

	now := time.Now()
	taskqueue.SetTaskStatus(p.TaskID, taskqueue.TypeICPQuery, "running", 0, "查询中...")
	if h.DB != nil {
		h.DB.Model(&models.AsyncTask{}).Where("id = ?", p.TaskID).
			Updates(map[string]interface{}{"status": "running", "started_at": now})
	}

	result, err := services.RunICPQuery(ctx, services.ICPQueryOptions{
		Query:     req.Query,
		QueryType: req.QueryType,
		// Worker-side timeout is also a single-target budget. The Asynq task
		// context remains the overall task budget.
		Timeout: 5 * time.Minute,
	})
	if err != nil && result == nil {
		taskqueue.SetTaskStatus(p.TaskID, taskqueue.TypeICPQuery, "failed", 0, err.Error())
		if h.DB != nil {
			h.DB.Model(&models.AsyncTask{}).Where("id = ?", p.TaskID).
				Updates(map[string]interface{}{"status": "failed", "error": err.Error()})
		}
		return err
	}

	resultData := map[string]interface{}{
		"targets":        result.Targets,
		"records":        result.Records,
		"domains":        result.Domains,
		"total_domains":  result.TotalDomains,
		"duration":       result.Duration,
		"failed_targets": result.FailedTargets,
		"errors":         result.Errors,
		"partial":        result.Partial,
		"warning":        result.Warning,
	}
	resultJSON, _ := json.Marshal(resultData)
	completedAt := time.Now()

	message := fmt.Sprintf("查询完成，共发现 %d 个域名", result.TotalDomains)
	if err != nil || result.Partial {
		message = fmt.Sprintf("查询部分完成，共发现 %d 个域名，%d 个目标未完成", result.TotalDomains, len(result.FailedTargets))
	}
	taskqueue.SetTaskStatus(p.TaskID, taskqueue.TypeICPQuery, "completed", 100, message)
	taskqueue.SetTaskResult(p.TaskID, resultData)

	if h.DB != nil {
		h.DB.Model(&models.AsyncTask{}).Where("id = ?", p.TaskID).
			Updates(map[string]interface{}{
				"status": "completed", "progress": 100,
				"result": string(resultJSON), "completed_at": completedAt,
			})
	}

	fmt.Printf("✅ [Worker] ICP查询完成: task=%s domains=%d\n", p.TaskID, result.TotalDomains)
	return nil
}
