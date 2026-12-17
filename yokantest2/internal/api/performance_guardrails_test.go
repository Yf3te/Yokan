package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"

	"yokantest2/internal/assets"
	"yokantest2/internal/models"
	taskmodel "yokantest2/internal/models/task"
)

func openPerformanceGuardrailsDB(t *testing.T) *gorm.DB {
	t.Helper()

	dsn := fmt.Sprintf("file:%s?mode=memory&cache=shared", t.Name())
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite db: %v", err)
	}

	if err := db.AutoMigrate(
		&assets.Project{},
		&taskmodel.Task{},
		&models.AttackChain{},
		&models.AttackModule{},
		&models.AttackModuleTool{},
		&models.AttackExecution{},
		&models.AttackChainResult{},
	); err != nil {
		t.Fatalf("auto migrate: %v", err)
	}

	return db
}

func TestGetProjectsSupportsPagination(t *testing.T) {
	gin.SetMode(gin.TestMode)

	db := openPerformanceGuardrailsDB(t)
	handler := NewProjectHandler(db)

	now := time.Now()
	projects := []assets.Project{
		{Name: "alpha", Status: "active", CreatedAt: now, UpdatedAt: now},
		{Name: "beta", Status: "pending", CreatedAt: now, UpdatedAt: now},
		{Name: "gamma", Status: "completed", CreatedAt: now, UpdatedAt: now},
	}
	if err := db.Create(&projects).Error; err != nil {
		t.Fatalf("seed projects: %v", err)
	}

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/projects?page=2&page_size=1", nil)
	c.Request.URL.RawQuery = "page=2&page_size=1"

	handler.GetProjects(c)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var response struct {
		Success bool `json:"success"`
		Data    struct {
			Items    []ProjectResponse `json:"items"`
			Total    int64             `json:"total"`
			Page     int               `json:"page"`
			PageSize int               `json:"page_size"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}

	if !response.Success {
		t.Fatalf("expected success response: %s", w.Body.String())
	}
	if response.Data.Total != 3 {
		t.Fatalf("expected total 3, got %d", response.Data.Total)
	}
	if response.Data.Page != 2 || response.Data.PageSize != 1 {
		t.Fatalf("unexpected pagination metadata: %#v", response.Data)
	}
	if len(response.Data.Items) != 1 || response.Data.Items[0].Name != "beta" {
		t.Fatalf("expected second page to contain beta, got %#v", response.Data.Items)
	}
}

func TestGetAttackChainsSupportsPagination(t *testing.T) {
	gin.SetMode(gin.TestMode)

	db := openPerformanceGuardrailsDB(t)
	handler := NewAttackChainHandler(db)

	chains := []models.AttackChain{
		{Name: "chain-a", Status: "active", Type: "modular"},
		{Name: "chain-b", Status: "active", Type: "modular"},
		{Name: "chain-c", Status: "active", Type: "modular"},
	}
	if err := db.Create(&chains).Error; err != nil {
		t.Fatalf("seed chains: %v", err)
	}
	modules := []models.AttackModule{
		{ChainID: chains[0].ID, Name: "mod-a", Type: "domain", Enabled: true},
		{ChainID: chains[1].ID, Name: "mod-b", Type: "domain", Enabled: true},
		{ChainID: chains[2].ID, Name: "mod-c", Type: "domain", Enabled: true},
	}
	if err := db.Create(&modules).Error; err != nil {
		t.Fatalf("seed modules: %v", err)
	}

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/attack-chains?page=2&page_size=1", nil)
	c.Request.URL.RawQuery = "page=2&page_size=1"

	handler.GetAttackChains(c)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var response struct {
		Success bool `json:"success"`
		Data    struct {
			Items    []AttackChain `json:"items"`
			Total    int64         `json:"total"`
			Page     int           `json:"page"`
			PageSize int           `json:"page_size"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}

	if !response.Success {
		t.Fatalf("expected success response: %s", w.Body.String())
	}
	if response.Data.Total != 3 {
		t.Fatalf("expected total 3, got %d", response.Data.Total)
	}
	if response.Data.Page != 2 || response.Data.PageSize != 1 {
		t.Fatalf("unexpected pagination metadata: %#v", response.Data)
	}
	if len(response.Data.Items) != 1 || response.Data.Items[0].Name != "chain-b" {
		t.Fatalf("expected second page to contain chain-b, got %#v", response.Data.Items)
	}
	if len(response.Data.Items[0].Modules) != 1 || response.Data.Items[0].Modules[0].Name != "mod-b" {
		t.Fatalf("expected preloaded module for chain-b, got %#v", response.Data.Items[0].Modules)
	}
}

func TestGetProjectSettlementSummaryUsesLatestExecutionIDForTerminalRuns(t *testing.T) {
	gin.SetMode(gin.TestMode)

	db := openPerformanceGuardrailsDB(t)
	handler := NewProjectHandler(db)

	now := time.Date(2026, 5, 7, 9, 0, 0, 0, time.UTC)
	project := assets.Project{
		Name:              "terminal-run",
		Status:            "failed",
		LatestExecutionID: "exec_failed_settlement_1",
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	if err := db.Create(&project).Error; err != nil {
		t.Fatalf("seed project: %v", err)
	}

	execution := models.AttackExecution{
		ExecUID:   "exec_failed_settlement_1",
		ProjectID: project.ID,
		ChainID:   6,
		Status:    "failed",
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := db.Create(&execution).Error; err != nil {
		t.Fatalf("seed execution: %v", err)
	}

	payloadBytes, err := json.Marshal(map[string]interface{}{"subdomain": "a.example.com"})
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	if err := db.Create(&models.AttackChainResult{
		ExecutionDBID: execution.ID,
		ExecutionUID:  execution.ExecUID,
		ProjectID:     project.ID,
		ChainID:       execution.ChainID,
		DataType:      "subdomain_result",
		ResultKey:     "a.example.com",
		ResultHash:    "hash-failed-subdomain",
		Payload:       string(payloadBytes),
	}).Error; err != nil {
		t.Fatalf("seed structured result: %v", err)
	}

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/projects/1/settlement?summary_only=1", nil)
	c.Request.URL.RawQuery = "summary_only=1"
	c.Params = gin.Params{{Key: "id", Value: fmt.Sprintf("%d", project.ID)}}

	handler.GetProjectSettlement(c)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var response struct {
		Success bool `json:"success"`
		Data    struct {
			LatestExecutionID string `json:"latest_execution_id"`
			Summary           struct {
				Counts map[string]int `json:"counts"`
			} `json:"summary"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !response.Success {
		t.Fatalf("expected success response: %s", w.Body.String())
	}
	if response.Data.LatestExecutionID != "exec_failed_settlement_1" {
		t.Fatalf("expected latest execution id from terminal execution, got %q", response.Data.LatestExecutionID)
	}
	if got := response.Data.Summary.Counts["subdomain_result"]; got != 1 {
		t.Fatalf("expected summary to count latest failed execution results, got %d", got)
	}
}
