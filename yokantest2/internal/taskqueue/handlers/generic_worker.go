package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"yokantest2/internal/models"
	"yokantest2/internal/taskqueue"

	"github.com/hibiken/asynq"
	"gorm.io/gorm"
)

// GenericWorker 通用异步任务 Worker
// 用于将原有同步 Handler 的核心逻辑包装为 asynq Worker
type GenericWorker struct {
	DB      *gorm.DB
	Handler func(ctx context.Context, taskID string, rawPayload json.RawMessage) (interface{}, error)
}

func (w *GenericWorker) ProcessTask(ctx context.Context, t *asynq.Task) error {
	var base struct {
		TaskID string `json:"task_id"`
	}
	if err := json.Unmarshal(t.Payload(), &base); err != nil {
		return fmt.Errorf("解析载荷失败: %w", err)
	}

	taskType := t.Type()
	fmt.Printf("🔧 [Worker] 开始执行: type=%s task=%s\n", taskType, base.TaskID)

	now := time.Now()
	taskqueue.SetTaskStatus(base.TaskID, taskType, "running", 0, "执行中...")
	w.DB.Model(&models.AsyncTask{}).Where("id = ?", base.TaskID).
		Updates(map[string]interface{}{"status": "running", "started_at": now})

	result, err := w.Handler(ctx, base.TaskID, t.Payload())
	if err != nil {
		taskqueue.SetTaskStatus(base.TaskID, taskType, "failed", 0, err.Error())
		w.DB.Model(&models.AsyncTask{}).Where("id = ?", base.TaskID).
			Updates(map[string]interface{}{"status": "failed", "error": err.Error()})
		return err
	}

	resultJSON, _ := json.Marshal(result)
	completedAt := time.Now()
	taskqueue.SetTaskStatus(base.TaskID, taskType, "completed", 100, "执行完成")
	taskqueue.SetTaskResult(base.TaskID, result)
	w.DB.Model(&models.AsyncTask{}).Where("id = ?", base.TaskID).
		Updates(map[string]interface{}{
			"status": "completed", "progress": 100,
			"result": string(resultJSON), "completed_at": completedAt,
		})

	fmt.Printf("✅ [Worker] 执行完成: type=%s task=%s\n", taskType, base.TaskID)
	return nil
}
