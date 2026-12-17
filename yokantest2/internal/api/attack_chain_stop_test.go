package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"yokantest2/internal/models"
	"yokantest2/internal/services"
	"yokantest2/internal/taskqueue"
)

func invokeExecutionStop(t *testing.T, handler *AttackChainHandler, executionID string, force bool) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	path := "/api/v1/executions/" + executionID + "/stop"
	if force {
		path = "/api/v1/executions/" + executionID + "/force-stop"
	}
	c.Request = httptest.NewRequest(http.MethodPost, path, nil)
	c.Params = gin.Params{{Key: "execution_id", Value: executionID}}
	if force {
		handler.ForceStopExecution(c)
	} else {
		handler.StopExecution(c)
	}
	return w
}

func TestStopExecutionMarksStoppingUntilWorkerAcknowledges(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db := openAttackChainIncrementalTestDB(t)
	execution := models.AttackExecution{ExecUID: "exec_graceful_stop", ChainID: 6, Status: "running", Progress: 42}
	if err := db.Create(&execution).Error; err != nil {
		t.Fatalf("seed execution: %v", err)
	}

	handler := NewAttackChainHandler(db)
	var requestedMode taskqueue.ExecutionControlMode
	handler.requestExecutionControl = func(taskID string, mode taskqueue.ExecutionControlMode) error {
		if taskID != execution.ExecUID {
			t.Fatalf("taskID=%q, want %q", taskID, execution.ExecUID)
		}
		requestedMode = mode
		return nil
	}

	w := invokeExecutionStop(t, handler, execution.ExecUID, false)
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	if requestedMode != taskqueue.ExecutionControlGraceful {
		t.Fatalf("mode=%q, want graceful", requestedMode)
	}
	var updated models.AttackExecution
	if err := db.First(&updated, execution.ID).Error; err != nil {
		t.Fatalf("load execution: %v", err)
	}
	if updated.Status != "stopping" {
		t.Fatalf("status=%q, want stopping", updated.Status)
	}
	if updated.EndTime != nil {
		t.Fatal("API must not write end_time before worker ACK")
	}

	var response struct {
		Data struct {
			Status string `json:"status"`
			Mode   string `json:"mode"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if response.Data.Status != "stopping" || response.Data.Mode != "graceful" {
		t.Fatalf("unexpected response: %s", w.Body.String())
	}
}

func TestForceStopExecutionEscalatesStoppingState(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db := openAttackChainIncrementalTestDB(t)
	execution := models.AttackExecution{ExecUID: "exec_force_stop", ChainID: 6, Status: "stopping", Progress: 63}
	if err := db.Create(&execution).Error; err != nil {
		t.Fatalf("seed execution: %v", err)
	}
	handler := NewAttackChainHandler(db)
	handler.requestExecutionControl = func(_ string, mode taskqueue.ExecutionControlMode) error {
		if mode != taskqueue.ExecutionControlForce {
			t.Fatalf("mode=%q, want force", mode)
		}
		return nil
	}

	w := invokeExecutionStop(t, handler, execution.ExecUID, true)
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var updated models.AttackExecution
	if err := db.First(&updated, execution.ID).Error; err != nil {
		t.Fatalf("load execution: %v", err)
	}
	if updated.Status != "force_stopping" {
		t.Fatalf("status=%q, want force_stopping", updated.Status)
	}
	if updated.EndTime != nil {
		t.Fatal("force-stop API must wait for worker ACK")
	}
}

func TestGracefulStopCannotDowngradeForceStopping(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db := openAttackChainIncrementalTestDB(t)
	execution := models.AttackExecution{ExecUID: "exec_force_monotonic", ChainID: 6, Status: "force_stopping", Progress: 63}
	if err := db.Create(&execution).Error; err != nil {
		t.Fatalf("seed execution: %v", err)
	}
	handler := NewAttackChainHandler(db)
	var requestedMode taskqueue.ExecutionControlMode
	handler.requestExecutionControl = func(_ string, mode taskqueue.ExecutionControlMode) error {
		requestedMode = mode
		return nil
	}

	w := invokeExecutionStop(t, handler, execution.ExecUID, false)
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	if requestedMode != taskqueue.ExecutionControlForce {
		t.Fatalf("mode=%q, want force", requestedMode)
	}
	var updated models.AttackExecution
	if err := db.First(&updated, execution.ID).Error; err != nil {
		t.Fatalf("load execution: %v", err)
	}
	if updated.Status != "force_stopping" {
		t.Fatalf("status=%q, force stop was downgraded", updated.Status)
	}
}

func TestStopExecutionPersistsDatabaseFallbackWhenControlWriteFails(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db := openAttackChainIncrementalTestDB(t)
	execution := models.AttackExecution{ExecUID: "exec_control_failure", ChainID: 6, Status: "running"}
	if err := db.Create(&execution).Error; err != nil {
		t.Fatalf("seed execution: %v", err)
	}
	handler := NewAttackChainHandler(db)
	handler.requestExecutionControl = func(string, taskqueue.ExecutionControlMode) error {
		return errors.New("redis unavailable")
	}

	w := invokeExecutionStop(t, handler, execution.ExecUID, false)
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var updated models.AttackExecution
	if err := db.First(&updated, execution.ID).Error; err != nil {
		t.Fatalf("load execution: %v", err)
	}
	if updated.Status != "stopping" {
		t.Fatalf("status=%q, want durable stopping fallback after failed control write", updated.Status)
	}
	if !strings.Contains(w.Body.String(), `"control_delivery":"database_fallback"`) {
		t.Fatalf("response did not report database fallback: %s", w.Body.String())
	}
}

func TestGetExecutionStatusPrefersWorkerStoppedAckOverStaleStoppingMemory(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db := openAttackChainIncrementalTestDB(t)
	now := time.Now().UTC()
	execution := models.AttackExecution{
		ExecUID:   "exec_worker_ack",
		ChainID:   6,
		Status:    "stopped",
		Progress:  58,
		CreatedAt: now.Add(-time.Minute),
		UpdatedAt: now,
	}
	if err := db.Create(&execution).Error; err != nil {
		t.Fatalf("seed execution: %v", err)
	}
	handler := NewAttackChainHandler(db)
	registerExecutionContextForTest(t, handler.Executor, &services.ExecutionContext{
		ID:         execution.ExecUID,
		DBRecordID: execution.ID,
		Status:     "stopping",
		Progress:   42,
	}, now.Add(-30*time.Second))

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/executions/"+execution.ExecUID, nil)
	c.Params = gin.Params{{Key: "execution_id", Value: execution.ExecUID}}
	handler.GetExecutionStatus(c)
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var response struct {
		Data struct {
			Status string `json:"status"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if response.Data.Status != "stopped" {
		t.Fatalf("status=%q, want worker ACK stopped; body=%s", response.Data.Status, w.Body.String())
	}
}

func TestStopExecutionDoesNotOverwriteConcurrentCompletion(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db := openAttackChainIncrementalTestDB(t)
	execution := models.AttackExecution{ExecUID: "exec_complete_race", ChainID: 6, Status: "running"}
	if err := db.Create(&execution).Error; err != nil {
		t.Fatalf("seed execution: %v", err)
	}
	handler := NewAttackChainHandler(db)
	handler.requestExecutionControl = func(string, taskqueue.ExecutionControlMode) error {
		return db.Model(&models.AttackExecution{}).Where("id = ?", execution.ID).Update("status", "completed").Error
	}

	w := invokeExecutionStop(t, handler, execution.ExecUID, false)
	if w.Code != http.StatusConflict {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var updated models.AttackExecution
	if err := db.First(&updated, execution.ID).Error; err != nil {
		t.Fatalf("load execution: %v", err)
	}
	if updated.Status != "completed" {
		t.Fatalf("status=%q, want completed", updated.Status)
	}
}
