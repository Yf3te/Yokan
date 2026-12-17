package services

import (
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"yokantest2/internal/assets"
	"yokantest2/internal/models"
	"yokantest2/internal/taskqueue"
)

func TestStopAtExecutionBoundaryHandlesGracefulRequest(t *testing.T) {
	executor := &AttackChainExecutor{
		executionControlReader: func(string) (taskqueue.ExecutionControl, bool, error) {
			return taskqueue.ExecutionControl{Mode: taskqueue.ExecutionControlGraceful}, true, nil
		},
	}
	execution := &ExecutionContext{ID: "exec_boundary", Status: "running"}
	err := executor.stopAtExecutionBoundary(execution)
	if !errors.Is(err, errExecutionStopped) {
		t.Fatalf("err=%v, want errExecutionStopped", err)
	}
	if execution.Status != "stopped" {
		t.Fatalf("status=%q, want stopped", execution.Status)
	}
}

func TestExecutionControlWatcherCancelsOnlyForceStop(t *testing.T) {
	var force atomic.Bool
	executor := &AttackChainExecutor{
		executionControlReader: func(string) (taskqueue.ExecutionControl, bool, error) {
			mode := taskqueue.ExecutionControlGraceful
			if force.Load() {
				mode = taskqueue.ExecutionControlForce
			}
			return taskqueue.ExecutionControl{Mode: mode}, true, nil
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	execution := &ExecutionContext{ID: "exec_watch", ctx: ctx, cancelFunc: cancel}
	stopWatcher := executor.startExecutionControlWatcher(execution)
	defer stopWatcher()

	select {
	case <-ctx.Done():
		t.Fatal("graceful stop must not cancel in-flight context")
	case <-time.After(600 * time.Millisecond):
	}

	force.Store(true)
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("force stop did not cancel worker context")
	}
}

func TestExecutionStopControlPrefersDatabaseForceOverStaleRedisGraceful(t *testing.T) {
	db := newAttackChainFileLeakTestDB(t)
	record := models.AttackExecution{ExecUID: "exec_force_db_fallback", ChainID: 1, Status: "force_stopping"}
	if err := db.Create(&record).Error; err != nil {
		t.Fatalf("create execution: %v", err)
	}
	executor := newMinimalAttackChainExecutor(db)
	executor.executionControlReader = func(string) (taskqueue.ExecutionControl, bool, error) {
		return taskqueue.ExecutionControl{Mode: taskqueue.ExecutionControlGraceful, RequestID: "stale-graceful"}, true, nil
	}

	control, requested := executor.executionStopControl(record.ExecUID)
	if !requested || control.Mode != taskqueue.ExecutionControlForce {
		t.Fatalf("control=%+v requested=%v, want force", control, requested)
	}
}

func TestCloneExecutionOptionsCreatesImmutableNestedSnapshot(t *testing.T) {
	original := map[string]interface{}{
		"targets": []interface{}{"old.example"},
		"config":  map[string]interface{}{"timeout": 30},
	}
	cloned := cloneExecutionOptions(original)
	original["targets"].([]interface{})[0] = "new.example"
	original["config"].(map[string]interface{})["timeout"] = 90

	if got := cloned["targets"].([]interface{})[0]; got != "old.example" {
		t.Fatalf("cloned target=%v, want old.example", got)
	}
	if got := cloned["config"].(map[string]interface{})["timeout"]; got != float64(30) {
		t.Fatalf("cloned timeout=%v, want 30", got)
	}
}

func TestRestoreExecutionUsesImmutableTargetOptionsAndGraphSnapshots(t *testing.T) {
	db := newAttackChainFileLeakTestDB(t)
	graphJSON, err := json.Marshal([]ToolNodeExecution{{
		ID:       "snapshot-node",
		Name:     "快照工具",
		Type:     "other",
		Status:   "pending",
		Config:   map[string]interface{}{"timeout": float64(17)},
		Children: []string{},
	}})
	if err != nil {
		t.Fatalf("marshal graph: %v", err)
	}
	record := models.AttackExecution{
		ExecUID:         "exec_snapshot_restore",
		ChainID:         999,
		Target:          "old.example",
		OptionsSnapshot: `{"nested":{"timeout":31}}`,
		GraphSnapshot:   string(graphJSON),
		Status:          "queued",
	}
	if err := db.Create(&record).Error; err != nil {
		t.Fatalf("create execution: %v", err)
	}

	executor := newMinimalAttackChainExecutor(db)
	execution, err := executor.restoreExecutionFromDB(context.Background(), record.ExecUID, nil)
	if err != nil {
		t.Fatalf("restore execution: %v", err)
	}
	if execution.Input != "old.example" {
		t.Fatalf("target=%q, want immutable snapshot target", execution.Input)
	}
	if len(execution.Nodes) != 1 || execution.Nodes[0].ID != "snapshot-node" || execution.Nodes[0].Name != "快照工具" {
		t.Fatalf("restored graph=%#v", execution.Nodes)
	}
	nested, ok := execution.Options["nested"].(map[string]interface{})
	if !ok || nested["timeout"] != float64(31) {
		t.Fatalf("restored options=%#v", execution.Options)
	}
}

func TestFinishExecutionAcknowledgesStopThatWonCompletionRace(t *testing.T) {
	db := newAttackChainFileLeakTestDB(t)
	record := models.AttackExecution{
		ExecUID: "exec_terminal_cas",
		ChainID: 1,
		Status:  "force_stopping",
	}
	if err := db.Create(&record).Error; err != nil {
		t.Fatalf("create execution: %v", err)
	}

	executor := newMinimalAttackChainExecutor(db)
	execution := &ExecutionContext{
		ID:          record.ExecUID,
		DBRecordID:  record.ID,
		Status:      "completed",
		Progress:    100,
		Results:     map[string]interface{}{},
		NodeResults: map[string]*NodeResult{},
	}
	executor.finishExecutionProcess(execution)

	var updated models.AttackExecution
	if err := db.First(&updated, record.ID).Error; err != nil {
		t.Fatalf("reload execution: %v", err)
	}
	if updated.Status != "stopped" || updated.EndTime == nil {
		t.Fatalf("terminal CAS did not acknowledge stop: %+v", updated)
	}
}

func TestFileLeakChildTimeoutKeepsParentStopPending(t *testing.T) {
	db := newAttackChainFileLeakTestDB(t)
	parent := models.AttackExecution{ExecUID: "exec_child_pending", ChainID: 1, Status: "force_stopping"}
	if err := db.Create(&parent).Error; err != nil {
		t.Fatalf("create parent: %v", err)
	}
	child := models.FileLeakScanTask{Status: "running", ParentTaskID: parent.ExecUID}
	if err := db.Create(&child).Error; err != nil {
		t.Fatalf("create child: %v", err)
	}

	executor := newMinimalAttackChainExecutor(db)
	executor.fileLeakStopAckTimeout = 20 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, _, err := executor.waitForFileLeakWorkerTask(
		ctx,
		&ExecutionContext{ID: parent.ExecUID},
		&ToolNodeExecution{ID: "file-leak", Name: "智能文件泄露扫描"},
		child.ID,
		"child-pending-progress",
		[]string{"https://target.example"},
		map[string]interface{}{},
	)
	if !errors.Is(err, errExecutionStopPendingChildAck) {
		t.Fatalf("err=%v, want pending child ACK", err)
	}
	var updatedParent models.AttackExecution
	if err := db.First(&updatedParent, parent.ID).Error; err != nil {
		t.Fatalf("reload parent: %v", err)
	}
	if updatedParent.Status != "force_stopping" || updatedParent.EndTime != nil {
		t.Fatalf("parent must remain transitional before child ACK: %+v", updatedParent)
	}
}

func TestOldExecutionCannotOverwriteNewProjectExecutionStatus(t *testing.T) {
	db := newAttackChainFileLeakTestDB(t)
	if err := db.AutoMigrate(&assets.Project{}); err != nil {
		t.Fatalf("migrate project: %v", err)
	}
	project := assets.Project{
		Name:              "project",
		Status:            "running",
		CurrentStep:       "new execution running",
		LatestExecutionID: "exec-new",
	}
	if err := db.Create(&project).Error; err != nil {
		t.Fatalf("create project: %v", err)
	}

	executor := newMinimalAttackChainExecutor(db)
	executor.updateCurrentProjectExecutionStatus(&ExecutionContext{ID: "exec-old", ProjectID: project.ID}, "stopped", "执行已停止")
	var updated assets.Project
	if err := db.First(&updated, project.ID).Error; err != nil {
		t.Fatalf("reload project: %v", err)
	}
	if updated.Status != "running" || updated.CurrentStep != "new execution running" {
		t.Fatalf("old execution overwrote current project state: %+v", updated)
	}

	executor.updateCurrentProjectExecutionStatus(&ExecutionContext{ID: "exec-new", ProjectID: project.ID}, "completed", "执行完成")
	if err := db.First(&updated, project.ID).Error; err != nil {
		t.Fatalf("reload current project: %v", err)
	}
	if updated.Status != "completed" || updated.CurrentStep != "执行完成" {
		t.Fatalf("current execution did not update project state: %+v", updated)
	}
}
