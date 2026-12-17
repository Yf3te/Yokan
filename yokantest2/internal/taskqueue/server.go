package taskqueue

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/hibiken/asynq"
)

// TaskServer asynq 服务端封装
type TaskServer struct {
	server *asynq.Server
	mux    *asynq.ServeMux
}

// NewTaskServer 创建任务服务端
func NewTaskServer(opt asynq.RedisClientOpt, concurrency int) *TaskServer {
	if concurrency <= 0 {
		concurrency = 10
	}

	srv := asynq.NewServer(opt, asynq.Config{
		Concurrency: concurrency,
		Queues: map[string]int{
			"critical": 6, // 指纹、子域名、端口扫描
			"default":  3, // Host碰撞、子公司、Swagger、ICP
			"low":      1, // 搜索引擎
		},
		StrictPriority: true,
		ErrorHandler: asynq.ErrorHandlerFunc(func(ctx context.Context, task *asynq.Task, err error) {
			fmt.Printf("❌ 任务执行失败: type=%s err=%v\n", task.Type(), err)
		}),
	})

	return &TaskServer{
		server: srv,
		mux:    asynq.NewServeMux(),
	}
}

// RegisterHandler 注册任务处理器
func (s *TaskServer) RegisterHandler(taskType string, handler asynq.Handler) {
	s.mux.Handle(taskType, observeTaskHandler(taskType, handler))
	fmt.Printf("📋 注册 Worker: %s\n", taskType)
}

// Start 启动 Worker 服务（阻塞，应在 goroutine 中调用）
func (s *TaskServer) Start() error {
	fmt.Println("🚀 asynq Worker 服务启动中...")
	return s.server.Start(s.mux)
}

// Shutdown 优雅关闭
func (s *TaskServer) Shutdown() {
	fmt.Println("⏹️  asynq Worker 服务关闭中...")
	s.server.Shutdown()
}

type observedTaskHandler struct {
	taskType string
	next     asynq.Handler
}

func observeTaskHandler(taskType string, next asynq.Handler) asynq.Handler {
	return &observedTaskHandler{taskType: taskType, next: next}
}

func (h *observedTaskHandler) ProcessTask(ctx context.Context, t *asynq.Task) error {
	taskID := extractTaskIDFromPayload(t.Payload())
	if taskID == "" {
		return h.next.ProcessTask(ctx, t)
	}

	started := time.Now()
	AppendTaskEvent(taskID, "log", "info", "worker", fmt.Sprintf("Worker 已接收任务：%s", h.taskType), map[string]interface{}{
		"task_type": h.taskType,
	})
	SetTaskMetrics(taskID, map[string]interface{}{
		"task_type":         h.taskType,
		"worker_started_at": started.UnixMilli(),
	})

	stopHeartbeat := make(chan struct{})
	heartbeatStopped := make(chan struct{})
	go func() {
		defer close(heartbeatStopped)
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				AppendTaskEvent(taskID, "log", "warn", "worker", "任务上下文已取消，等待处理器收尾", map[string]interface{}{
					"task_type": h.taskType,
					"elapsed_s": int(time.Since(started).Seconds()),
				})
				return
			case <-stopHeartbeat:
				return
			case <-ticker.C:
				elapsed := int(time.Since(started).Seconds())
				AppendTaskEvent(taskID, "heartbeat", "debug", "heartbeat", fmt.Sprintf("Worker 心跳：运行 %ds", elapsed), map[string]interface{}{
					"task_type": h.taskType,
					"elapsed_s": elapsed,
				})
				SetTaskMetrics(taskID, map[string]interface{}{
					"task_type":          h.taskType,
					"worker_elapsed_s":   elapsed,
					"last_heartbeat_at":  time.Now().UnixMilli(),
					"last_heartbeat_msg": fmt.Sprintf("Worker 心跳：运行 %ds", elapsed),
				})
			}
		}
	}()

	err := h.next.ProcessTask(ctx, t)
	close(stopHeartbeat)
	<-heartbeatStopped

	durationMS := time.Since(started).Milliseconds()
	if err != nil {
		AppendTaskEvent(taskID, "log", "error", "worker", fmt.Sprintf("Worker 执行失败：%v", err), map[string]interface{}{
			"task_type":   h.taskType,
			"duration_ms": durationMS,
		})
		SetTaskMetrics(taskID, map[string]interface{}{
			"task_type":          h.taskType,
			"worker_finished_at": time.Now().UnixMilli(),
			"worker_duration_ms": durationMS,
			"worker_error":       err.Error(),
		})
		return err
	}

	AppendTaskEvent(taskID, "log", "info", "worker", fmt.Sprintf("Worker 执行完成，耗时 %s", time.Duration(durationMS)*time.Millisecond), map[string]interface{}{
		"task_type":   h.taskType,
		"duration_ms": durationMS,
	})
	SetTaskMetrics(taskID, map[string]interface{}{
		"task_type":          h.taskType,
		"worker_finished_at": time.Now().UnixMilli(),
		"worker_duration_ms": durationMS,
	})
	return nil
}

func extractTaskIDFromPayload(payload []byte) string {
	var raw map[string]interface{}
	if err := json.Unmarshal(payload, &raw); err != nil {
		return ""
	}
	for _, key := range []string{"task_id", "taskId", "TaskID", "id"} {
		if val, ok := raw[key]; ok {
			if id := normalizeTaskID(val); id != "" {
				return id
			}
		}
	}
	return ""
}

func normalizeTaskID(val interface{}) string {
	switch v := val.(type) {
	case string:
		return strings.TrimSpace(v)
	case float64:
		if v > 0 {
			return strconv.FormatInt(int64(v), 10)
		}
	case int:
		if v > 0 {
			return strconv.Itoa(v)
		}
	case int64:
		if v > 0 {
			return strconv.FormatInt(v, 10)
		}
	case uint:
		if v > 0 {
			return strconv.FormatUint(uint64(v), 10)
		}
	case uint64:
		if v > 0 {
			return strconv.FormatUint(v, 10)
		}
	}
	return ""
}
