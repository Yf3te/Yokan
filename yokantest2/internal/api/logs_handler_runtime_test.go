package api

import (
	"encoding/json"
	"testing"
	"time"

	"yokantest2/internal/taskqueue"
)

func TestRuntimeEventToLogEntryPreservesTaskContext(t *testing.T) {
	raw, err := json.Marshal(taskqueue.TaskRuntimeStreamEvent{
		TaskRuntimeEvent: taskqueue.TaskRuntimeEvent{
			Type:      "log",
			Level:     "info",
			Stage:     "file_leak",
			Message:   "文件泄漏扫描开始",
			Target:    "https://example.com",
			Timestamp: time.Date(2026, 6, 24, 15, 0, 0, 0, time.Local).UnixMilli(),
		},
		TaskID: "29",
	})
	if err != nil {
		t.Fatalf("marshal event: %v", err)
	}

	entry, ok := runtimeEventToLogEntry(raw)
	if !ok {
		t.Fatalf("expected event to convert")
	}
	if entry.Kind != "runtime" || entry.TaskID != "29" || entry.Source != "file_leak" || entry.Target != "https://example.com" {
		t.Fatalf("unexpected log entry context: %#v", entry)
	}
	if entry.Message != "文件泄漏扫描开始" || entry.Level != "INFO" {
		t.Fatalf("unexpected log entry text: %#v", entry)
	}
}
