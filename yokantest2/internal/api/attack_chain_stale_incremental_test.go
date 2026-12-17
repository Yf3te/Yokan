package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"yokantest2/internal/models"
	"yokantest2/internal/services"
)

func TestGetExecutionIncrementalUsesDatabaseSnapshotWhenMemoryExecutionIsStale(t *testing.T) {
	gin.SetMode(gin.TestMode)

	db := openAttackChainIncrementalTestDB(t)
	handler := NewAttackChainHandler(db)

	dbUpdatedAt := time.Date(2026, 4, 11, 6, 8, 0, 0, time.UTC)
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
		ExecUID:       "exec_stale_incremental_1",
		ProjectID:     4,
		ChainID:       6,
		Status:        "running",
		Progress:      12.5,
		CurrentStep:   1,
		NodesSnapshot: string(nodesSnapshotBytes),
		CreatedAt:     dbUpdatedAt.Add(-1 * time.Minute),
		UpdatedAt:     dbUpdatedAt,
	}
	if err := db.Create(&record).Error; err != nil {
		t.Fatalf("seed attack execution: %v", err)
	}

	staleMemory := &services.ExecutionContext{
		ID:          "exec_stale_incremental_1",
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
	c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/executions/exec_stale_incremental_1/incremental?since=0", nil)
	c.Params = gin.Params{{Key: "execution_id", Value: "exec_stale_incremental_1"}}

	handler.GetExecutionIncremental(c)

	if w.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d with body %s", w.Code, w.Body.String())
	}

	var response struct {
		Success bool `json:"success"`
		Data    struct {
			Updates []struct {
				DataType string                 `json:"data_type"`
				Payload  map[string]interface{} `json:"payload"`
			} `json:"updates"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}

	if !response.Success {
		t.Fatalf("expected success response, got body %s", w.Body.String())
	}
	if len(response.Data.Updates) == 0 {
		t.Fatalf("expected stale memory to fall back to database snapshot updates, got none")
	}
	if response.Data.Updates[0].DataType != "execution_status" {
		t.Fatalf("expected first update to be execution_status, got %q", response.Data.Updates[0].DataType)
	}
	if got := response.Data.Updates[0].Payload["status"]; got != "running" {
		t.Fatalf("expected running status from fresher DB snapshot, got %#v", got)
	}
	if got := response.Data.Updates[0].Payload["progress"]; got != 12.5 {
		t.Fatalf("expected progress 12.5 from fresher DB snapshot, got %#v", got)
	}
}
