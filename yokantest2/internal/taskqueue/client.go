package taskqueue

import (
	"fmt"

	"github.com/hibiken/asynq"
)

// TaskEnqueuer 是可替换的 asynq 入队接口，便于 API handler 测试和降级。
type TaskEnqueuer interface {
	EnqueueTask(taskType string, payload []byte, opts ...asynq.Option) (*asynq.TaskInfo, error)
}

// TaskClient asynq 客户端封装
type TaskClient struct {
	client *asynq.Client
}

// NewTaskClient 创建任务客户端
func NewTaskClient(opt asynq.RedisClientOpt) *TaskClient {
	return &TaskClient{
		client: asynq.NewClient(opt),
	}
}

// EnqueueTask 提交任务到队列
func (c *TaskClient) EnqueueTask(taskType string, payload []byte, opts ...asynq.Option) (*asynq.TaskInfo, error) {
	task := asynq.NewTask(taskType, payload)
	info, err := c.client.Enqueue(task, opts...)
	if err != nil {
		return nil, fmt.Errorf("入队失败 [%s]: %w", taskType, err)
	}
	fmt.Printf("✅ 任务已入队: type=%s id=%s queue=%s\n", taskType, info.ID, info.Queue)
	return info, nil
}

// Close 关闭客户端
func (c *TaskClient) Close() error {
	return c.client.Close()
}
