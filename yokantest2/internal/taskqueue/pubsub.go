package taskqueue

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

// SSE Pub/Sub channel prefix
const sseChannelPrefix = "yokan:sse:"
const sseBufferPrefix = "yokan:ssebuf:"
const sseBufferMaxLen = 4000

// GetRedisClient 返回底层 Redis 客户端（供 Pub/Sub 使用）
// 如果 TaskStore 未初始化，则返回 nil
func GetRedisClient() *redis.Client {
	if globalStore == nil {
		return nil
	}
	return globalStore.rdb
}

// PublishSSEUpdate 向 Redis Channel 发布 SSE 更新（Worker 进程调用）
func PublishSSEUpdate(executionID string, data []byte) error {
	rdb := GetRedisClient()
	if rdb == nil {
		return fmt.Errorf("Redis 客户端未初始化")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	pipe := rdb.Pipeline()
	pipe.Publish(ctx, sseChannelPrefix+executionID, data)
	pipe.RPush(ctx, sseBufferPrefix+executionID, data)
	pipe.LTrim(ctx, sseBufferPrefix+executionID, -sseBufferMaxLen, -1)
	pipe.Expire(ctx, sseBufferPrefix+executionID, taskTTL)
	_, err := pipe.Exec(ctx)
	return err
}

// SubscribeSSE 订阅 Redis Channel 接收 SSE 更新（HTTP 进程调用）
func SubscribeSSE(ctx context.Context, executionID string) *redis.PubSub {
	rdb := GetRedisClient()
	if rdb == nil {
		return nil
	}
	return rdb.Subscribe(ctx, sseChannelPrefix+executionID)
}

// GetBufferedSSEUpdatesSince 读取 Redis 中缓存的跨进程增量事件
func GetBufferedSSEUpdatesSince(executionID string, since int64) ([][]byte, error) {
	rdb := GetRedisClient()
	if rdb == nil {
		return nil, fmt.Errorf("Redis 客户端未初始化")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	values, err := rdb.LRange(ctx, sseBufferPrefix+executionID, 0, -1).Result()
	if err != nil {
		return nil, err
	}

	result := make([][]byte, 0, len(values))
	for _, value := range values {
		payload := []byte(value)
		if since <= 0 {
			result = append(result, payload)
			continue
		}

		var envelope struct {
			Timestamp int64 `json:"timestamp"`
		}
		if err := json.Unmarshal(payload, &envelope); err != nil {
			continue
		}
		if envelope.Timestamp > since {
			result = append(result, payload)
		}
	}

	return result, nil
}

// TryAcquireExecutionLock 尝试获取执行锁（分布式锁，防止并发执行同一任务）
// 返回 true 表示成功获取锁，lockValue 用于释放锁
func TryAcquireExecutionLock(executionID string, ttl time.Duration) (bool, string, error) {
	rdb := GetRedisClient()
	if rdb == nil {
		// Redis 不可用时放行，降级为无锁模式
		return true, "", nil
	}
	lockKey := "yokan:exec_lock:" + executionID
	lockValue := fmt.Sprintf("%d", time.Now().UnixNano())

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	ok, err := rdb.SetNX(ctx, lockKey, lockValue, ttl).Result()
	if err != nil {
		return false, "", fmt.Errorf("获取执行锁失败: %w", err)
	}
	return ok, lockValue, nil
}

// ReleaseExecutionLock 释放执行锁（使用 Lua 脚本保证原子性）
func ReleaseExecutionLock(executionID, lockValue string) {
	rdb := GetRedisClient()
	if rdb == nil || lockValue == "" {
		return
	}
	lockKey := "yokan:exec_lock:" + executionID

	// Lua 脚本：只有 value 匹配时才删除（避免误删其他 Worker 的锁）
	script := redis.NewScript(`
		if redis.call("get", KEYS[1]) == ARGV[1] then
			return redis.call("del", KEYS[1])
		else
			return 0
		end
	`)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	script.Run(ctx, rdb, []string{lockKey}, lockValue)
}

// RefreshExecutionLock 刷新执行锁 TTL（Worker 每层完成后调用，防止长时间执行导致锁过期）
func RefreshExecutionLock(executionID, lockValue string, ttl time.Duration) {
	rdb := GetRedisClient()
	if rdb == nil || lockValue == "" {
		return
	}
	lockKey := "yokan:exec_lock:" + executionID

	script := redis.NewScript(`
		if redis.call("get", KEYS[1]) == ARGV[1] then
			return redis.call("pexpire", KEYS[1], ARGV[2])
		else
			return 0
		end
	`)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	script.Run(ctx, rdb, []string{lockKey}, lockValue, ttl.Milliseconds())
}

// StartAutoRefreshLock 启动后台 goroutine 自动续期分布式锁
// 每隔 ttl/3 续期一次，直到 stopCh 关闭或锁丢失
// 返回一个 stop channel，关闭它即停止续期
func StartAutoRefreshLock(executionID, lockValue string, ttl time.Duration) chan struct{} {
	stopCh := make(chan struct{})
	if lockValue == "" {
		return stopCh
	}

	interval := ttl / 3
	if interval < 5*time.Second {
		interval = 5 * time.Second
	}

	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				rdb := GetRedisClient()
				if rdb == nil {
					return
				}
				lockKey := "yokan:exec_lock:" + executionID
				script := redis.NewScript(`
					if redis.call("get", KEYS[1]) == ARGV[1] then
						return redis.call("pexpire", KEYS[1], ARGV[2])
					else
						return 0
					end
				`)
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				result, err := script.Run(ctx, rdb, []string{lockKey}, lockValue, ttl.Milliseconds()).Int()
				cancel()
				if err != nil || result == 0 {
					// 锁已丢失或 Redis 异常，停止续期
					return
				}
			}
		}
	}()

	return stopCh
}
