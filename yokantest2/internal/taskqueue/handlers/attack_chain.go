package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"runtime/debug"
	"time"

	"yokantest2/internal/models"
	"yokantest2/internal/taskqueue"

	"github.com/hibiken/asynq"
	"gorm.io/gorm"
)

// AttackChainExecutorInterface 攻击链执行器接口
// 避免循环依赖，由 services.AttackChainExecutor 实现
type AttackChainExecutorInterface interface {
	ExecuteChainByTaskID(ctx context.Context, chainID uint, input string, options map[string]interface{}) error
}

// AttackChainHandler 攻击链 asynq Worker
type AttackChainHandler struct {
	Executor AttackChainExecutorInterface
	DB       *gorm.DB
}

func NewAttackChainWorker(executor AttackChainExecutorInterface, db ...*gorm.DB) *AttackChainHandler {
	h := &AttackChainHandler{Executor: executor}
	if len(db) > 0 {
		h.DB = db[0]
	}
	return h
}

func (h *AttackChainHandler) ProcessTask(ctx context.Context, t *asynq.Task) error {
	var p taskqueue.AttackChainPayload
	if err := json.Unmarshal(t.Payload(), &p); err != nil {
		return fmt.Errorf("解析攻击链载荷失败: %w", err)
	}

	log.Printf("🔗 [asynq Worker] 攻击链任务开始: task=%s chain=%d", p.TaskID, p.ChainID)

	// 🔥 Panic Recovery：防止第三方探测 Payload 触发的 panic 拖垮 Worker 进程
	var execErr error
	func() {
		defer func() {
			if r := recover(); r != nil {
				stack := debug.Stack()
				errMsg := fmt.Sprintf("攻击链 Worker panic: %v\n%s", r, string(stack))
				log.Printf("🔥 [asynq Worker] PANIC RECOVERED: task=%s\n%s", p.TaskID, errMsg)

				execErr = fmt.Errorf("任务异常崩溃: %v", r)

				// 写入 Redis 状态
				taskqueue.SetTaskStatus(p.TaskID, taskqueue.TypeAttackChain, "failed", 0, errMsg)

				// 写入 DB
				if h.DB != nil {
					now := time.Now()
					h.DB.Model(&models.AsyncTask{}).Where("id = ?", p.TaskID).
						Updates(map[string]interface{}{
							"status":       "failed",
							"error":        errMsg,
							"completed_at": now,
						})
				}
			}
		}()

		// 将 asynq task_id 注入 options，供 executor 查找 ExecutionContext
		if p.Options == nil {
			p.Options = make(map[string]interface{})
		}
		p.Options["_asynq_task_id"] = p.TaskID

		execErr = h.Executor.ExecuteChainByTaskID(ctx, p.ChainID, p.Input, p.Options)
	}()

	if execErr != nil {
		log.Printf("❌ [asynq Worker] 攻击链执行失败: task=%s err=%v", p.TaskID, execErr)
		return execErr
	}

	log.Printf("✅ [asynq Worker] 攻击链任务完成: task=%s", p.TaskID)
	return nil
}
