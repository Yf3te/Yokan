package taskqueue

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestNormalizeExecutionControlMode(t *testing.T) {
	mode, err := normalizeExecutionControlMode(" FORCE ")
	if err != nil {
		t.Fatalf("normalize force: %v", err)
	}
	if mode != ExecutionControlForce {
		t.Fatalf("mode=%q, want force", mode)
	}
	if _, err := normalizeExecutionControlMode("unknown"); err == nil {
		t.Fatal("expected invalid mode error")
	}
}

func TestExecutionControlRedisLifecycle(t *testing.T) {
	if os.Getenv("YOKAN_REDIS_INTEGRATION") != "1" {
		t.Skip("set YOKAN_REDIS_INTEGRATION=1 to run against local Redis")
	}
	if err := InitTaskStore(RedisConfig{
		Addr:     "127.0.0.1:10090",
		Password: os.Getenv("YOKAN_REDIS_PASSWORD"),
	}); err != nil {
		t.Fatalf("init redis store: %v", err)
	}
	taskID := fmt.Sprintf("test-execution-control-%d", time.Now().UnixNano())
	metaKey := taskMetaPrefix + taskID
	controlKey := executionControlKey(taskID)
	t.Cleanup(func() {
		_ = globalStore.rdb.Del(context.Background(), metaKey, controlKey).Err()
	})

	if err := globalStore.rdb.HSet(context.Background(), metaKey, "sentinel", "keep").Err(); err != nil {
		t.Fatalf("seed taskmeta: %v", err)
	}

	if err := RequestExecutionControl(taskID, ExecutionControlGraceful); err != nil {
		t.Fatalf("request graceful: %v", err)
	}
	control, requested, err := GetExecutionControl(taskID)
	if err != nil || !requested || control.Mode != ExecutionControlGraceful {
		t.Fatalf("graceful control=%+v requested=%v err=%v", control, requested, err)
	}
	if _, err := uuid.Parse(control.RequestID); err != nil {
		t.Fatalf("request ID %q is not a UUID: %v", control.RequestID, err)
	}
	firstRequestID := control.RequestID
	assertExecutionControlTTL(t, controlKey)
	meta, err := globalStore.rdb.HGetAll(context.Background(), metaKey).Result()
	if err != nil {
		t.Fatalf("read taskmeta: %v", err)
	}
	if len(meta) != 1 || meta["sentinel"] != "keep" {
		t.Fatalf("execution control leaked into taskmeta: %#v", meta)
	}

	if err := RequestExecutionControl(taskID, ExecutionControlForce); err != nil {
		t.Fatalf("request force: %v", err)
	}
	if err := RequestExecutionControl(taskID, ExecutionControlGraceful); err != nil {
		t.Fatalf("request graceful after force: %v", err)
	}
	control, requested, err = GetExecutionControl(taskID)
	if err != nil || !requested || control.Mode != ExecutionControlForce {
		t.Fatalf("force control=%+v requested=%v err=%v", control, requested, err)
	}
	if control.RequestID == firstRequestID {
		t.Fatalf("request ID was not replaced: %q", control.RequestID)
	}
	latestRequestID := control.RequestID
	assertExecutionControlTTL(t, controlKey)

	deleted, err := ClearExecutionControlIfRequestID(taskID, firstRequestID)
	if err != nil {
		t.Fatalf("stale compare-and-delete: %v", err)
	}
	if deleted {
		t.Fatal("stale request ID deleted the current command")
	}
	control, requested, err = GetExecutionControl(taskID)
	if err != nil || !requested || control.RequestID != latestRequestID || control.Mode != ExecutionControlForce {
		t.Fatalf("current command changed after stale cleanup: control=%+v requested=%v err=%v", control, requested, err)
	}

	deleted, err = ClearExecutionControlIfRequestID(taskID, latestRequestID)
	if err != nil {
		t.Fatalf("matching compare-and-delete: %v", err)
	}
	if !deleted {
		t.Fatal("matching request ID did not delete the command")
	}
	_, requested, err = GetExecutionControl(taskID)
	if err != nil || requested {
		t.Fatalf("control still present requested=%v err=%v", requested, err)
	}
}

func assertExecutionControlTTL(t *testing.T, key string) {
	t.Helper()
	ttl, err := globalStore.rdb.TTL(context.Background(), key).Result()
	if err != nil {
		t.Fatalf("read execution-control TTL: %v", err)
	}
	if ttl <= executionControlTTL-time.Minute || ttl > executionControlTTL {
		t.Fatalf("execution-control TTL=%s, want within (%s, %s]", ttl, executionControlTTL-time.Minute, executionControlTTL)
	}
}
