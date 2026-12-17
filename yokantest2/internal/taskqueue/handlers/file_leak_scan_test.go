package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hibiken/asynq"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"

	"yokantest2/internal/models"
	"yokantest2/internal/taskqueue"
)

func TestFileLeakTargetTimeoutDoesNotStopWholeTask(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:file_leak_worker_timeout?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite db: %v", err)
	}
	if err := db.AutoMigrate(&models.FileLeakScanTask{}, &models.FileLeakResult{}, &models.FileLeakDiscoveredRoute{}, &models.FileLeakDict{}, &models.SensitiveInfo{}); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * time.Second)
		_, _ = w.Write([]byte("slow"))
	}))
	defer slow.Close()

	fast := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><title>ok</title></html>`))
	}))
	defer fast.Close()

	task := models.FileLeakScanTask{
		TaskName:  "timeout isolation",
		TargetURL: slow.URL + "\n" + fast.URL,
		Status:    "pending",
	}
	if err := db.Create(&task).Error; err != nil {
		t.Fatalf("create task: %v", err)
	}

	payload, err := json.Marshal(taskqueue.FileLeakScanPayload{
		TaskID:            task.ID,
		TargetURLs:        []string{slow.URL, fast.URL},
		ScanModes:         []string{"__empty__"},
		GlobalConcurrency: 1,
		Concurrency:       1,
		TargetTimeout:     1,
		RequestTimeout:    1,
		VerifyFiles:       true,
	})
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}

	handler := NewFileLeakScanHandler(db)
	if err := handler.ProcessTask(context.Background(), asynq.NewTask(taskqueue.TypeFileLeakScan, payload)); err != nil {
		t.Fatalf("process task: %v", err)
	}

	var updated models.FileLeakScanTask
	if err := db.First(&updated, task.ID).Error; err != nil {
		t.Fatalf("load task: %v", err)
	}
	if updated.Status == "stopped" {
		t.Fatalf("single target timeout stopped whole task; task=%+v", updated)
	}
	if updated.Status != "completed" {
		t.Fatalf("task status=%q, want completed", updated.Status)
	}
	var count int64
	if err := db.Model(&models.FileLeakResult{}).Where("task_id = ?", task.ID).Count(&count).Error; err != nil {
		t.Fatalf("count results: %v", err)
	}
	if count == 0 {
		t.Fatal("expected fast target to continue and save at least one result")
	}
}

func TestFileLeakSingleTargetTimeoutCompletesWithWarning(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:file_leak_worker_single_timeout?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite db: %v", err)
	}
	if err := db.AutoMigrate(&models.FileLeakScanTask{}, &models.FileLeakResult{}, &models.FileLeakDiscoveredRoute{}, &models.FileLeakDict{}, &models.SensitiveInfo{}); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * time.Second)
		_, _ = w.Write([]byte("slow"))
	}))
	defer slow.Close()

	task := models.FileLeakScanTask{
		TaskName:  "single timeout",
		TargetURL: slow.URL,
		Status:    "pending",
	}
	if err := db.Create(&task).Error; err != nil {
		t.Fatalf("create task: %v", err)
	}

	payload, err := json.Marshal(taskqueue.FileLeakScanPayload{
		TaskID:            task.ID,
		TargetURLs:        []string{slow.URL},
		ScanModes:         []string{"__empty__"},
		GlobalConcurrency: 1,
		Concurrency:       1,
		TargetTimeout:     1,
		RequestTimeout:    1,
		VerifyFiles:       true,
	})
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}

	handler := NewFileLeakScanHandler(db)
	if err := handler.ProcessTask(context.Background(), asynq.NewTask(taskqueue.TypeFileLeakScan, payload)); err != nil {
		t.Fatalf("process task should not fail on single target timeout: %v", err)
	}

	var updated models.FileLeakScanTask
	if err := db.First(&updated, task.ID).Error; err != nil {
		t.Fatalf("load task: %v", err)
	}
	if updated.Status != "completed" {
		t.Fatalf("task status=%q, want completed", updated.Status)
	}
	if updated.ErrorMsg != "" {
		t.Fatalf("error_msg=%q, want empty timeout warning", updated.ErrorMsg)
	}
}

func TestFileLeakChildWorkerAcknowledgesParentOnlyAfterChildTerminal(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:file_leak_parent_ack?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite db: %v", err)
	}
	if err := db.AutoMigrate(&models.AttackExecution{}, &models.FileLeakScanTask{}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	parent := models.AttackExecution{ExecUID: "exec-parent-ack", ChainID: 1, Status: "force_stopping"}
	if err := db.Create(&parent).Error; err != nil {
		t.Fatalf("create parent: %v", err)
	}
	child := models.FileLeakScanTask{ParentTaskID: parent.ExecUID, Status: "running"}
	if err := db.Create(&child).Error; err != nil {
		t.Fatalf("create child: %v", err)
	}

	handler := NewFileLeakScanHandler(db)
	handler.ackParentAttackExecutionStop(child.ID)
	var updated models.AttackExecution
	if err := db.First(&updated, parent.ID).Error; err != nil {
		t.Fatalf("reload parent: %v", err)
	}
	if updated.Status != "force_stopping" || updated.EndTime != nil {
		t.Fatalf("nonterminal child must not ACK parent: %+v", updated)
	}

	if err := db.Model(&models.FileLeakScanTask{}).Where("id = ?", child.ID).Update("status", "stopped").Error; err != nil {
		t.Fatalf("stop child: %v", err)
	}
	handler.ackParentAttackExecutionStop(child.ID)
	if err := db.First(&updated, parent.ID).Error; err != nil {
		t.Fatalf("reload acknowledged parent: %v", err)
	}
	if updated.Status != "stopped" || updated.EndTime == nil {
		t.Fatalf("terminal child did not ACK parent: %+v", updated)
	}
}
