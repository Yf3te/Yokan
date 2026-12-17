package taskqueue

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

const (
	taskStatusPrefix       = "yokan:task:"
	taskMetaPrefix         = "yokan:taskmeta:"
	taskResultPrefix       = "yokan:result:"
	taskPartialPrefix      = "yokan:partial:" // 增量结果 (Redis List)
	taskEventPrefix        = "yokan:taskevent:"
	taskEventStreamKey     = "yokan:taskevent:stream"
	taskEventStreamSeqKey  = "yokan:taskevent:stream:seq"
	taskPayloadPrefix      = "yokan:taskpayload:"
	executionControlPrefix = "yokan:execution-control:"
	taskDedupPrefix        = "yokan:dedup:"
	taskTTL                = 24 * time.Hour
	executionControlTTL    = 24 * time.Hour
	taskEventStreamMaxLen  = 5000
)

type ExecutionControlMode string

const (
	ExecutionControlGraceful ExecutionControlMode = "graceful"
	ExecutionControlForce    ExecutionControlMode = "force"
)

type ExecutionControl struct {
	Mode        ExecutionControlMode `json:"mode"`
	RequestedAt int64                `json:"requested_at"`
	RequestID   string               `json:"request_id"`
}

// TaskStatusInfo 任务状态信息
type TaskStatusInfo struct {
	TaskID   string  `json:"task_id"`
	Type     string  `json:"type"`
	Status   string  `json:"status"`   // pending/running/completed/failed/cancelled
	Progress float64 `json:"progress"` // 0-100
	Message  string  `json:"message"`
}

// TaskRuntimeEvent 是写入 Redis 的轻量运行日志/心跳事件。
// 它用于让前端判断任务是真的在跑，还是队列/worker/后端卡住。
type TaskRuntimeEvent struct {
	Type      string                 `json:"type"` // log/heartbeat
	Level     string                 `json:"level"`
	Stage     string                 `json:"stage"`
	Message   string                 `json:"message"`
	Target    string                 `json:"target,omitempty"`
	Data      map[string]interface{} `json:"data,omitempty"`
	Timestamp int64                  `json:"timestamp"` // unix milliseconds
}

// TaskRuntimeStreamEvent 是全局运行日志流条目。它把所有异步工具的
// task runtime 事件汇总到一个 Redis List，供 /worker-logs 这类全局页面
// 跨 API/worker 进程展示真实工具执行日志，而不是只看 API stdout/Gin access。
type TaskRuntimeStreamEvent struct {
	TaskRuntimeEvent
	TaskID string `json:"task_id"`
	Seq    int64  `json:"seq"`
}

// TaskStore Redis 任务状态存储
type TaskStore struct {
	rdb *redis.Client
}

var globalStore *TaskStore

// InitTaskStore 初始化全局任务存储
func InitTaskStore(opt RedisConfig) error {
	rdb := redis.NewClient(&redis.Options{
		Addr:     opt.Addr,
		Password: opt.Password,
		DB:       opt.DB,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := rdb.Ping(ctx).Err(); err != nil {
		return fmt.Errorf("Redis 连接失败: %w", err)
	}
	globalStore = &TaskStore{rdb: rdb}
	fmt.Println("✅ Redis 任务存储初始化成功")
	return nil
}

// GetStore 获取全局存储实例
func GetStore() *TaskStore {
	return globalStore
}

func normalizeExecutionControlMode(mode ExecutionControlMode) (ExecutionControlMode, error) {
	switch ExecutionControlMode(strings.ToLower(strings.TrimSpace(string(mode)))) {
	case ExecutionControlGraceful:
		return ExecutionControlGraceful, nil
	case ExecutionControlForce:
		return ExecutionControlForce, nil
	default:
		return "", fmt.Errorf("不支持的执行停止模式: %s", mode)
	}
}

func executionControlKey(taskID string) string {
	return executionControlPrefix + strings.TrimSpace(taskID)
}

// RequestExecutionControl writes a distributed stop command consumed by workers.
// Force is monotonic: a later graceful request cannot downgrade it.
func RequestExecutionControl(taskID string, mode ExecutionControlMode) error {
	if globalStore == nil {
		return fmt.Errorf("TaskStore 未初始化")
	}
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return fmt.Errorf("taskID 不能为空")
	}
	normalized, err := normalizeExecutionControlMode(mode)
	if err != nil {
		return err
	}
	requestID := uuid.NewString()

	const script = `
local current = redis.call('HGET', KEYS[1], 'mode')
local next_mode = ARGV[1]
if current == 'force' then
  next_mode = current
end
redis.call('HSET', KEYS[1], 'mode', next_mode, 'requested_at', ARGV[2], 'request_id', ARGV[3])
redis.call('EXPIRE', KEYS[1], ARGV[4])
return next_mode
`
	return globalStore.rdb.Eval(
		context.Background(),
		script,
		[]string{executionControlKey(taskID)},
		string(normalized),
		time.Now().UnixMilli(),
		requestID,
		int64(executionControlTTL/time.Second),
	).Err()
}

func GetExecutionControl(taskID string) (ExecutionControl, bool, error) {
	if globalStore == nil {
		return ExecutionControl{}, false, fmt.Errorf("TaskStore 未初始化")
	}
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return ExecutionControl{}, false, fmt.Errorf("taskID 不能为空")
	}
	values, err := globalStore.rdb.HMGet(
		context.Background(),
		executionControlKey(taskID),
		"mode",
		"requested_at",
		"request_id",
	).Result()
	if err != nil {
		return ExecutionControl{}, false, err
	}
	if len(values) == 0 || values[0] == nil || strings.TrimSpace(fmt.Sprintf("%v", values[0])) == "" {
		return ExecutionControl{}, false, nil
	}
	mode, err := normalizeExecutionControlMode(ExecutionControlMode(fmt.Sprintf("%v", values[0])))
	if err != nil {
		return ExecutionControl{}, false, err
	}
	requestedAt := int64(0)
	if len(values) > 1 && values[1] != nil {
		requestedAt, _ = strconv.ParseInt(strings.TrimSpace(fmt.Sprintf("%v", values[1])), 10, 64)
	}
	requestID := ""
	if len(values) > 2 && values[2] != nil {
		requestID = strings.TrimSpace(fmt.Sprintf("%v", values[2]))
	}
	return ExecutionControl{Mode: mode, RequestedAt: requestedAt, RequestID: requestID}, true, nil
}

// ClearExecutionControl unconditionally removes the current command.
// New worker cleanup should use ClearExecutionControlIfRequestID so it cannot
// delete a command that was replaced while the worker was stopping.
func ClearExecutionControl(taskID string) error {
	if globalStore == nil || strings.TrimSpace(taskID) == "" {
		return nil
	}
	return globalStore.rdb.Del(context.Background(), executionControlKey(taskID)).Err()
}

// ClearExecutionControlIfRequestID atomically removes the current command only
// when it still matches the command consumed by the caller.
func ClearExecutionControlIfRequestID(taskID, requestID string) (bool, error) {
	if globalStore == nil {
		return false, fmt.Errorf("TaskStore 未初始化")
	}
	taskID = strings.TrimSpace(taskID)
	requestID = strings.TrimSpace(requestID)
	if taskID == "" || requestID == "" {
		return false, nil
	}

	const script = `
if redis.call('HGET', KEYS[1], 'request_id') ~= ARGV[1] then
  return 0
end
return redis.call('DEL', KEYS[1])
`
	deleted, err := globalStore.rdb.Eval(
		context.Background(),
		script,
		[]string{executionControlKey(taskID)},
		requestID,
	).Int64()
	return deleted == 1, err
}

func taskPayloadSnapshotKey(taskID, name string) string {
	return taskPayloadPrefix + taskID + ":" + strings.TrimSpace(name)
}

// SetTaskPayloadSnapshot stores a private replay/recovery payload for a task.
// It is intentionally kept outside taskmeta because /tasks/:id/runtime returns
// taskmeta to the UI and payloads may contain custom headers or proxy details.
func SetTaskPayloadSnapshot(taskID, name string, payload []byte) {
	if globalStore == nil || strings.TrimSpace(taskID) == "" || strings.TrimSpace(name) == "" || len(payload) == 0 {
		return
	}
	ctx := context.Background()
	globalStore.rdb.Set(ctx, taskPayloadSnapshotKey(taskID, name), payload, taskTTL)
}

// GetTaskPayloadSnapshot returns the private replay/recovery payload saved for a task.
func GetTaskPayloadSnapshot(taskID, name string) ([]byte, error) {
	if globalStore == nil {
		return nil, fmt.Errorf("TaskStore 未初始化")
	}
	if strings.TrimSpace(taskID) == "" || strings.TrimSpace(name) == "" {
		return nil, fmt.Errorf("taskID/name 不能为空")
	}
	return globalStore.rdb.Get(context.Background(), taskPayloadSnapshotKey(taskID, name)).Bytes()
}

// SetTaskStatus 设置任务状态
func SetTaskStatus(taskID, taskType, status string, progress float64, message string) {
	if globalStore == nil {
		return
	}
	info := TaskStatusInfo{
		TaskID:   taskID,
		Type:     taskType,
		Status:   status,
		Progress: progress,
		Message:  message,
	}
	data, _ := json.Marshal(info)
	ctx := context.Background()
	pipe := globalStore.rdb.Pipeline()
	pipe.Set(ctx, taskStatusPrefix+taskID, data, taskTTL)
	pipe.HSet(ctx, taskMetaPrefix+taskID, map[string]interface{}{
		"task_id":    taskID,
		"type":       taskType,
		"status":     status,
		"progress":   progress,
		"message":    message,
		"updated_at": time.Now().Unix(),
	})
	pipe.Expire(ctx, taskMetaPrefix+taskID, taskTTL)
	_, _ = pipe.Exec(ctx)
}

// AppendTaskEvent 追加任务运行事件到 Redis List。
// 事件数量通常很少（阶段日志 + 低频心跳），保留 24h 便于页面切换后恢复。
func AppendTaskEvent(taskID, eventType, level, stage, message string, data map[string]interface{}) {
	if globalStore == nil || taskID == "" {
		return
	}
	if eventType == "" {
		eventType = "log"
	}
	if level == "" {
		level = "info"
	}
	event := TaskRuntimeEvent{
		Type:      eventType,
		Level:     level,
		Stage:     strings.TrimSpace(stage),
		Message:   strings.TrimSpace(message),
		Data:      data,
		Timestamp: time.Now().UnixMilli(),
	}
	if event.Message == "" {
		event.Message = event.Stage
	}
	if data != nil {
		if target, ok := data["target"].(string); ok {
			event.Target = target
		}
	}
	raw, _ := json.Marshal(event)
	ctx := context.Background()
	seq, err := globalStore.rdb.Incr(ctx, taskEventStreamSeqKey).Result()
	if err != nil || seq <= 0 {
		seq = event.Timestamp
	}
	streamRaw, _ := json.Marshal(TaskRuntimeStreamEvent{
		TaskRuntimeEvent: event,
		TaskID:           taskID,
		Seq:              seq,
	})

	pipe := globalStore.rdb.Pipeline()
	pipe.RPush(ctx, taskEventPrefix+taskID, raw)
	pipe.Expire(ctx, taskEventPrefix+taskID, taskTTL)
	pipe.RPush(ctx, taskEventStreamKey, streamRaw)
	pipe.LTrim(ctx, taskEventStreamKey, -taskEventStreamMaxLen, -1)
	pipe.Expire(ctx, taskEventStreamKey, taskTTL)
	pipe.Expire(ctx, taskEventStreamSeqKey, taskTTL)
	pipe.HSet(ctx, taskMetaPrefix+taskID, map[string]interface{}{
		"last_event_at":      event.Timestamp,
		"last_event_stage":   event.Stage,
		"last_event_message": event.Message,
	})
	if eventType == "heartbeat" {
		pipe.HSet(ctx, taskMetaPrefix+taskID, "last_heartbeat_at", event.Timestamp)
	}
	pipe.Expire(ctx, taskMetaPrefix+taskID, taskTTL)
	_, _ = pipe.Exec(ctx)
}

// GetTaskEventStream 获取全局工具运行日志事件（seq > offset，最多 limit 条）。
// 这里不用 Redis List 下标作为游标，因为全局流会 LTRIM 保留最近事件；
// 如果用下标，列表被裁剪后前端 since=5000 会永远等于 total=5000 而看不到新日志。
func GetTaskEventStream(offset, limit int64) ([]json.RawMessage, int64, error) {
	if globalStore == nil {
		return nil, 0, fmt.Errorf("TaskStore 未初始化")
	}
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 {
		limit = 200
	}
	if limit > 500 {
		limit = 500
	}

	ctx := context.Background()
	total, err := globalStore.rdb.Get(ctx, taskEventStreamSeqKey).Int64()
	if err == redis.Nil {
		total, err = globalStore.rdb.LLen(ctx, taskEventStreamKey).Result()
	}
	if err != nil {
		return nil, 0, err
	}
	vals, err := globalStore.rdb.LRange(ctx, taskEventStreamKey, 0, -1).Result()
	if err != nil {
		return nil, total, err
	}
	events := make([]json.RawMessage, 0, len(vals))
	for i, v := range vals {
		seq := int64(i + 1)
		var event TaskRuntimeStreamEvent
		if err := json.Unmarshal([]byte(v), &event); err == nil && event.Seq > 0 {
			seq = event.Seq
		}
		if seq <= offset {
			continue
		}
		events = append(events, json.RawMessage(v))
		if int64(len(events)) >= limit {
			break
		}
	}
	return events, total, nil
}

// GetTaskEventStreamTotal 返回全局工具运行日志条目数量。
func GetTaskEventStreamTotal() (int64, error) {
	if globalStore == nil {
		return 0, fmt.Errorf("TaskStore 未初始化")
	}
	ctx := context.Background()
	total, err := globalStore.rdb.Get(ctx, taskEventStreamSeqKey).Int64()
	if err == redis.Nil {
		return globalStore.rdb.LLen(ctx, taskEventStreamKey).Result()
	}
	return total, err
}

// GetTaskEvents 获取任务运行事件（从 offset 开始，最多 limit 条）。
func GetTaskEvents(taskID string, offset, limit int64) ([]json.RawMessage, int64, error) {
	if globalStore == nil {
		return nil, 0, fmt.Errorf("TaskStore 未初始化")
	}
	if taskID == "" {
		return nil, 0, fmt.Errorf("taskID 不能为空")
	}
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 {
		limit = 200
	}
	if limit > 500 {
		limit = 500
	}

	ctx := context.Background()
	key := taskEventPrefix + taskID
	total, err := globalStore.rdb.LLen(ctx, key).Result()
	if err != nil {
		return nil, 0, err
	}
	if offset >= total {
		return nil, total, nil
	}
	stop := offset + limit - 1
	if stop >= total {
		stop = total - 1
	}
	vals, err := globalStore.rdb.LRange(ctx, key, offset, stop).Result()
	if err != nil {
		return nil, total, err
	}
	events := make([]json.RawMessage, len(vals))
	for i, v := range vals {
		events[i] = json.RawMessage(v)
	}
	return events, total, nil
}

// GetTaskStatus 获取任务状态
func GetTaskStatus(taskID string) (*TaskStatusInfo, error) {
	if globalStore == nil {
		return nil, fmt.Errorf("TaskStore 未初始化")
	}
	ctx := context.Background()
	data, err := globalStore.rdb.Get(ctx, taskStatusPrefix+taskID).Bytes()
	if err != nil {
		return nil, err
	}
	var info TaskStatusInfo
	if err := json.Unmarshal(data, &info); err != nil {
		return nil, err
	}
	return &info, nil
}

// GetTaskMeta 获取任务运行期扩展指标（心跳、阶段、结果计数等）。
func GetTaskMeta(taskID string) (map[string]string, error) {
	if globalStore == nil {
		return nil, fmt.Errorf("TaskStore 未初始化")
	}
	if strings.TrimSpace(taskID) == "" {
		return nil, fmt.Errorf("taskID 为空")
	}
	return globalStore.rdb.HGetAll(context.Background(), taskMetaPrefix+taskID).Result()
}

// SetTaskResult 存储任务结果
func SetTaskResult(taskID string, result interface{}) {
	if globalStore == nil {
		return
	}
	data, _ := json.Marshal(result)
	ctx := context.Background()
	globalStore.rdb.Set(ctx, taskResultPrefix+taskID, data, taskTTL)
}

// SetTaskMetrics 设置任务扩展指标（Redis Hash）
func SetTaskMetrics(taskID string, fields map[string]interface{}) {
	if globalStore == nil || taskID == "" || len(fields) == 0 {
		return
	}

	ctx := context.Background()
	fields["updated_at"] = time.Now().Unix()
	pipe := globalStore.rdb.Pipeline()
	pipe.HSet(ctx, taskMetaPrefix+taskID, fields)
	pipe.Expire(ctx, taskMetaPrefix+taskID, taskTTL)
	_, _ = pipe.Exec(ctx)
}

// SetToolProgress 设置工具级别的按目标进度
func SetToolProgress(taskID string, completed, total int, message string) {
	if taskID == "" {
		return
	}

	progress := 0.0
	if total > 0 {
		progress = float64(completed) / float64(total) * 100
	}

	status := "running"
	if total > 0 && completed >= total {
		status = "completed"
		progress = 100
	}

	SetTaskStatus(taskID, "tool:progress", status, progress, message)
	SetTaskMetrics(taskID, map[string]interface{}{
		"status":            status,
		"progress":          progress,
		"completed_targets": completed,
		"total_targets":     total,
		"message":           message,
	})
}

// AppendToolPartialResult 追加工具增量结果
func AppendToolPartialResult(taskID, dataType string, payload interface{}) {
	if taskID == "" {
		return
	}

	AppendPartialResult(taskID, map[string]interface{}{
		"data_type": dataType,
		"payload":   payload,
		"timestamp": time.Now().UnixMilli(),
	})
}

// GetTaskMetrics 获取任务扩展指标（Redis Hash）
func GetTaskMetrics(taskID string) (map[string]string, error) {
	if globalStore == nil {
		return nil, fmt.Errorf("TaskStore 未初始化")
	}
	ctx := context.Background()
	return globalStore.rdb.HGetAll(ctx, taskMetaPrefix+taskID).Result()
}

// GetTaskResult 获取任务结果
func GetTaskResult(taskID string) (json.RawMessage, error) {
	if globalStore == nil {
		return nil, fmt.Errorf("TaskStore 未初始化")
	}
	ctx := context.Background()
	data, err := globalStore.rdb.Get(ctx, taskResultPrefix+taskID).Bytes()
	if err != nil {
		return nil, err
	}
	return json.RawMessage(data), nil
}

// AppendPartialResult 追加增量结果到 Redis List
func AppendPartialResult(taskID string, items ...interface{}) {
	if globalStore == nil {
		return
	}
	ctx := context.Background()
	key := taskPartialPrefix + taskID
	payloads := make([]interface{}, 0, len(items))
	for _, item := range items {
		data, _ := json.Marshal(item)
		payloads = append(payloads, data)
	}
	pipe := globalStore.rdb.Pipeline()
	if len(payloads) > 0 {
		pipe.RPush(ctx, key, payloads...)
	}
	pipe.Expire(ctx, key, taskTTL)
	_, _ = pipe.Exec(ctx)
}

// GetPartialResults 获取增量结果（从 offset 开始）
// 返回从 offset 到末尾的所有元素，以及当前总数
func GetPartialResults(taskID string, offset int64) ([]json.RawMessage, int64, error) {
	return GetPartialResultsLimited(taskID, offset, 0)
}

// GetPartialResultsLimited 获取增量结果（从 offset 开始，最多 limit 条；limit<=0 表示不限）。
func GetPartialResultsLimited(taskID string, offset, limit int64) ([]json.RawMessage, int64, error) {
	if globalStore == nil {
		return nil, 0, fmt.Errorf("TaskStore 未初始化")
	}
	ctx := context.Background()
	key := taskPartialPrefix + taskID

	total, err := globalStore.rdb.LLen(ctx, key).Result()
	if err != nil {
		return nil, 0, err
	}

	if offset >= total {
		return nil, total, nil
	}

	stop := int64(-1)
	if limit > 0 {
		stop = offset + limit - 1
		if stop >= total {
			stop = total - 1
		}
	}

	vals, err := globalStore.rdb.LRange(ctx, key, offset, stop).Result()
	if err != nil {
		return nil, total, err
	}

	results := make([]json.RawMessage, len(vals))
	for i, v := range vals {
		results[i] = json.RawMessage(v)
	}
	return results, total, nil
}

// ResetTaskRuntime 清理任务运行期 Redis 缓冲区
func ResetTaskRuntime(taskID string) {
	if globalStore == nil || taskID == "" {
		return
	}

	ctx := context.Background()
	globalStore.rdb.Del(
		ctx,
		taskPartialPrefix+taskID,
		taskMetaPrefix+taskID,
		taskDedupPrefix+taskID+":subdomains",
	)
}

// AddUniqueTaskSetMembers 将值加入任务去重集合，仅返回新成员
func AddUniqueTaskSetMembers(taskID, setName string, members []string) ([]string, error) {
	if globalStore == nil {
		return nil, fmt.Errorf("TaskStore 未初始化")
	}
	if taskID == "" || setName == "" || len(members) == 0 {
		return nil, nil
	}

	normalized := make([]string, 0, len(members))
	for _, member := range members {
		cleaned := strings.ToLower(strings.TrimSpace(member))
		if cleaned == "" {
			continue
		}
		normalized = append(normalized, cleaned)
	}
	if len(normalized) == 0 {
		return nil, nil
	}

	ctx := context.Background()
	key := taskDedupPrefix + taskID + ":" + setName
	pipe := globalStore.rdb.Pipeline()
	cmds := make([]*redis.IntCmd, 0, len(normalized))
	for _, member := range normalized {
		cmds = append(cmds, pipe.SAdd(ctx, key, member))
	}

	_, err := pipe.Exec(ctx)
	globalStore.rdb.Expire(ctx, key, taskTTL)
	if err != nil && err != redis.Nil {
		return nil, err
	}

	uniqueMembers := make([]string, 0, len(normalized))
	for idx, cmd := range cmds {
		added, cmdErr := cmd.Result()
		if cmdErr != nil {
			return nil, cmdErr
		}
		if added > 0 {
			uniqueMembers = append(uniqueMembers, normalized[idx])
		}
	}

	return uniqueMembers, nil
}
