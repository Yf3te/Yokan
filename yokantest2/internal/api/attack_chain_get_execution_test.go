package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"
	"unsafe"

	"github.com/gin-gonic/gin"

	"yokantest2/internal/models"
	"yokantest2/internal/services"
)

func registerExecutionContextForTest(
	t *testing.T,
	executor *services.AttackChainExecutor,
	execution *services.ExecutionContext,
	lastUpdate time.Time,
) {
	t.Helper()

	rv := reflect.ValueOf(executor).Elem()
	executionsField := rv.FieldByName("executions")
	executions := reflect.NewAt(executionsField.Type(), unsafe.Pointer(executionsField.UnsafeAddr())).Elem()
	if executions.IsNil() {
		executions.Set(reflect.MakeMap(executions.Type()))
	}
	executions.SetMapIndex(reflect.ValueOf(execution.ID), reflect.ValueOf(execution))

	if !lastUpdate.IsZero() {
		lastUpdateField := reflect.ValueOf(execution).Elem().FieldByName("lastUpdate")
		reflect.NewAt(lastUpdateField.Type(), unsafe.Pointer(lastUpdateField.UnsafeAddr())).Elem().Set(reflect.ValueOf(lastUpdate))
	}
}

func TestGetExecutionPrefersFresherDatabaseSnapshotOverStaleMemoryState(t *testing.T) {
	gin.SetMode(gin.TestMode)

	db := openAttackChainIncrementalTestDB(t)
	handler := NewAttackChainHandler(db)

	dbUpdatedAt := time.Date(2026, 4, 11, 6, 6, 50, 0, time.UTC)
	nodesSnapshotBytes, err := json.Marshal([]map[string]interface{}{
		{
			"id":       "node-1",
			"name":     "智能目标处理器",
			"status":   "completed",
			"progress": 100,
		},
		{
			"id":       "node-2",
			"name":     "子域名收集",
			"status":   "running",
			"progress": 20,
		},
	})
	if err != nil {
		t.Fatalf("marshal nodes snapshot: %v", err)
	}

	record := models.AttackExecution{
		ExecUID:       "exec_stale_detail_1",
		ProjectID:     4,
		ChainID:       6,
		Status:        "running",
		Progress:      12.5,
		CurrentStep:   1,
		NodesSnapshot: string(nodesSnapshotBytes),
		CreatedAt:     dbUpdatedAt.Add(-2 * time.Minute),
		UpdatedAt:     dbUpdatedAt,
	}
	if err := db.Create(&record).Error; err != nil {
		t.Fatalf("seed attack execution: %v", err)
	}

	staleMemory := &services.ExecutionContext{
		ID:          "exec_stale_detail_1",
		ProjectID:   4,
		DBRecordID:  record.ID,
		Status:      "queued",
		CurrentStep: 0,
		TotalSteps:  8,
		Progress:    0,
		Nodes: []services.ToolNodeExecution{
			{ID: "node-1", Name: "智能目标处理器", Status: "pending", Progress: 0},
			{ID: "node-2", Name: "子域名收集", Status: "pending", Progress: 0},
		},
	}
	registerExecutionContextForTest(t, handler.Executor, staleMemory, dbUpdatedAt.Add(-2*time.Minute))

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/executions/exec_stale_detail_1?project_id=4", nil)
	c.Request.URL.RawQuery = "project_id=4"
	c.Params = gin.Params{{Key: "id", Value: "exec_stale_detail_1"}}

	handler.GetExecution(c)

	if w.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d with body %s", w.Code, w.Body.String())
	}

	var response struct {
		Success bool `json:"success"`
		Data    struct {
			Status   string  `json:"status"`
			Progress float64 `json:"progress"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}

	if !response.Success {
		t.Fatalf("expected success response, got body %s", w.Body.String())
	}
	if response.Data.Status != "running" {
		t.Fatalf("expected fresher database status 'running', got %q", response.Data.Status)
	}
	if response.Data.Progress != 12.5 {
		t.Fatalf("expected fresher database progress 12.5, got %v", response.Data.Progress)
	}
}

func TestGetExecutionKeepsFresherMemoryStateWhenDatabaseIsOlder(t *testing.T) {
	gin.SetMode(gin.TestMode)

	db := openAttackChainIncrementalTestDB(t)
	handler := NewAttackChainHandler(db)

	dbUpdatedAt := time.Date(2026, 4, 11, 6, 5, 0, 0, time.UTC)
	record := models.AttackExecution{
		ExecUID:     "exec_fresh_memory_1",
		ProjectID:   4,
		ChainID:     6,
		Status:      "running",
		Progress:    20,
		CurrentStep: 1,
		CreatedAt:   dbUpdatedAt.Add(-2 * time.Minute),
		UpdatedAt:   dbUpdatedAt,
	}
	if err := db.Create(&record).Error; err != nil {
		t.Fatalf("seed attack execution: %v", err)
	}

	freshMemory := &services.ExecutionContext{
		ID:          "exec_fresh_memory_1",
		ProjectID:   4,
		DBRecordID:  record.ID,
		Status:      "running",
		CurrentStep: 2,
		TotalSteps:  8,
		Progress:    55,
		Nodes: []services.ToolNodeExecution{
			{ID: "node-1", Name: "智能目标处理器", Status: "completed", Progress: 100},
			{ID: "node-2", Name: "子域名收集", Status: "running", Progress: 35},
		},
	}
	registerExecutionContextForTest(t, handler.Executor, freshMemory, dbUpdatedAt.Add(2*time.Minute))

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/executions/exec_fresh_memory_1?project_id=4", nil)
	c.Request.URL.RawQuery = "project_id=4"
	c.Params = gin.Params{{Key: "id", Value: "exec_fresh_memory_1"}}

	handler.GetExecution(c)

	if w.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d with body %s", w.Code, w.Body.String())
	}

	var response struct {
		Success bool `json:"success"`
		Data    struct {
			Status   string  `json:"status"`
			Progress float64 `json:"progress"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}

	if !response.Success {
		t.Fatalf("expected success response, got body %s", w.Body.String())
	}
	if response.Data.Status != "running" {
		t.Fatalf("expected memory status 'running', got %q", response.Data.Status)
	}
	if response.Data.Progress != 55 {
		t.Fatalf("expected fresher memory progress 55, got %v", response.Data.Progress)
	}
}
