package api

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"

	"yokantest2/internal/models"
)

func openAttackChainIncrementalTestDB(t *testing.T) *gorm.DB {
	t.Helper()

	dsn := fmt.Sprintf("file:%s?mode=memory&cache=shared", t.Name())
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite db: %v", err)
	}

	if err := db.AutoMigrate(&models.AttackExecution{}, &models.AttackChainResult{}, &models.AttackChainExportJob{}); err != nil {
		t.Fatalf("auto migrate: %v", err)
	}

	return db
}

func TestGetExecutionIncrementalFallsBackToDatabaseSnapshotsInSplitRuntime(t *testing.T) {
	gin.SetMode(gin.TestMode)

	db := openAttackChainIncrementalTestDB(t)
	handler := NewAttackChainHandler(db)

	updatedAt := time.Date(2026, 4, 10, 10, 30, 0, 0, time.UTC)
	nodesSnapshotBytes, err := json.Marshal([]map[string]interface{}{
		{
			"id":       "node-1",
			"name":     "智能目标处理器",
			"status":   "running",
			"progress": 35,
		},
		{
			"id":       "node-2",
			"name":     "子域名收集",
			"status":   "pending",
			"progress": 0,
		},
	})
	if err != nil {
		t.Fatalf("marshal nodes snapshot: %v", err)
	}

	record := models.AttackExecution{
		ExecUID:       "exec_split_runtime_1",
		ProjectID:     2,
		ChainID:       6,
		ChainName:     "全量1",
		Source:        "project",
		Target:        "example.com",
		Status:        "running",
		Progress:      35,
		NodesSnapshot: string(nodesSnapshotBytes),
		CurrentStep:   1,
		CreatedAt:     updatedAt,
		UpdatedAt:     updatedAt,
	}
	if err := db.Create(&record).Error; err != nil {
		t.Fatalf("seed attack execution: %v", err)
	}

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/executions/exec_split_runtime_1/incremental?since=0", nil)
	c.Params = gin.Params{{Key: "execution_id", Value: "exec_split_runtime_1"}}

	handler.GetExecutionIncremental(c)

	if w.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d with body %s", w.Code, w.Body.String())
	}

	var response struct {
		Success bool `json:"success"`
		Data    struct {
			ExecutionID string `json:"execution_id"`
			Updates     []struct {
				DataType  string                 `json:"data_type"`
				ProjectID uint                   `json:"project_id"`
				Payload   map[string]interface{} `json:"payload"`
			} `json:"updates"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}

	if !response.Success {
		t.Fatalf("expected success response, got body %s", w.Body.String())
	}
	if response.Data.ExecutionID != "exec_split_runtime_1" {
		t.Fatalf("unexpected execution id %q", response.Data.ExecutionID)
	}
	if len(response.Data.Updates) < 3 {
		t.Fatalf("expected execution and node snapshot updates, got %#v", response.Data.Updates)
	}

	first := response.Data.Updates[0]
	if first.DataType != "execution_status" {
		t.Fatalf("expected first update to be execution_status, got %q", first.DataType)
	}
	if first.ProjectID != 2 {
		t.Fatalf("expected project id 2, got %d", first.ProjectID)
	}
	if got := first.Payload["status"]; got != "running" {
		t.Fatalf("expected running status payload, got %#v", got)
	}
	if got := first.Payload["progress"]; got != float64(35) {
		t.Fatalf("expected progress 35, got %#v", got)
	}

	nodeUpdate := response.Data.Updates[1]
	if nodeUpdate.DataType != "node_status" {
		t.Fatalf("expected node_status update, got %q", nodeUpdate.DataType)
	}
	if got := nodeUpdate.Payload["node_id"]; got != "node-1" {
		t.Fatalf("expected node id node-1, got %#v", got)
	}
	if got := nodeUpdate.Payload["status"]; got != "running" {
		t.Fatalf("expected node running status, got %#v", got)
	}
}

func TestGetExecutionIncrementalDatabaseFallbackHonorsSince(t *testing.T) {
	gin.SetMode(gin.TestMode)

	db := openAttackChainIncrementalTestDB(t)
	handler := NewAttackChainHandler(db)

	updatedAt := time.Date(2026, 4, 10, 10, 35, 0, 0, time.UTC)
	record := models.AttackExecution{
		ExecUID:   "exec_split_runtime_2",
		ProjectID: 3,
		ChainID:   8,
		Status:    "running",
		Progress:  52,
		CreatedAt: updatedAt,
		UpdatedAt: updatedAt,
	}
	if err := db.Create(&record).Error; err != nil {
		t.Fatalf("seed attack execution: %v", err)
	}

	since := updatedAt.UnixMilli()
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/v1/executions/exec_split_runtime_2/incremental?since=%d", since), nil)
	c.Params = gin.Params{{Key: "execution_id", Value: "exec_split_runtime_2"}}
	c.Request.URL.RawQuery = fmt.Sprintf("since=%d", since)

	handler.GetExecutionIncremental(c)

	if w.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d with body %s", w.Code, w.Body.String())
	}

	var response struct {
		Success bool `json:"success"`
		Data    struct {
			Updates []json.RawMessage `json:"updates"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !response.Success {
		t.Fatalf("expected success response, got body %s", w.Body.String())
	}
	if len(response.Data.Updates) != 0 {
		t.Fatalf("expected no updates when snapshot is not newer than since, got %d", len(response.Data.Updates))
	}
}

func TestGetExecutionIncrementalFallsBackToResultsNodesWhenWorkerWritesResultsButNodesSnapshotIsEmpty(t *testing.T) {
	gin.SetMode(gin.TestMode)

	db := openAttackChainIncrementalTestDB(t)
	handler := NewAttackChainHandler(db)

	updatedAt := time.Date(2026, 4, 20, 3, 12, 0, 0, time.UTC)
	resultsBytes, err := json.Marshal(map[string]interface{}{
		"nodes": []map[string]interface{}{
			{
				"id":         "node-1",
				"name":       "智能目标处理器",
				"status":     "completed",
				"progress":   100,
				"input_data": []interface{}{"example.com"},
				"output_data": []interface{}{
					map[string]interface{}{"type": "target_result", "output": "example.com [主域名]"},
				},
			},
			{
				"id":       "node-2",
				"name":     "子域名收集",
				"status":   "running",
				"progress": 0,
				"input_data": []interface{}{
					map[string]interface{}{"type": "domain", "value": "example.com"},
				},
				"output_data": []interface{}{
					map[string]interface{}{"type": "subdomain_result", "subdomain": "a.example.com"},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("marshal results snapshot: %v", err)
	}

	record := models.AttackExecution{
		ExecUID:       "exec_split_runtime_results_only",
		ProjectID:     9,
		ChainID:       6,
		Status:        "running",
		Progress:      12.5,
		CurrentStep:   1,
		Results:       string(resultsBytes),
		CreatedAt:     updatedAt,
		UpdatedAt:     updatedAt,
		NodesSnapshot: "",
	}
	if err := db.Create(&record).Error; err != nil {
		t.Fatalf("seed attack execution: %v", err)
	}

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/executions/exec_split_runtime_results_only/incremental?since=0", nil)
	c.Params = gin.Params{{Key: "execution_id", Value: "exec_split_runtime_results_only"}}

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
	if len(response.Data.Updates) < 3 {
		t.Fatalf("expected snapshot updates from results fallback, got %#v", response.Data.Updates)
	}

	var runningNodeStatus map[string]interface{}
	var runningNodeResult map[string]interface{}
	for _, update := range response.Data.Updates {
		if update.DataType == "node_status" && update.Payload["node_id"] == "node-2" {
			runningNodeStatus = update.Payload
		}
		if update.DataType == "node_result" && update.Payload["node_id"] == "node-2" {
			runningNodeResult = update.Payload
		}
	}

	if runningNodeStatus == nil {
		t.Fatalf("expected node_status snapshot for running node, got %#v", response.Data.Updates)
	}
	if runningNodeStatus["input_data"] == nil {
		t.Fatalf("expected running node input_data to survive results fallback, got %#v", runningNodeStatus)
	}
	if runningNodeResult == nil {
		t.Fatalf("expected node_result snapshot for running node output, got %#v", response.Data.Updates)
	}
	if runningNodeResult["output_data"] == nil {
		t.Fatalf("expected running node output_data to survive results fallback, got %#v", runningNodeResult)
	}
}

func TestGetExecutionResultsPaginatesStructuredRowsAndCountsOnly(t *testing.T) {
	gin.SetMode(gin.TestMode)

	db := openAttackChainIncrementalTestDB(t)
	handler := NewAttackChainHandler(db)

	record := models.AttackExecution{
		ExecUID:   "exec_results_paged_1",
		ProjectID: 12,
		ChainID:   3,
		Status:    "completed",
		CreatedAt: time.Date(2026, 5, 7, 8, 0, 0, 0, time.UTC),
		UpdatedAt: time.Date(2026, 5, 7, 8, 1, 0, 0, time.UTC),
	}
	if err := db.Create(&record).Error; err != nil {
		t.Fatalf("seed attack execution: %v", err)
	}

	for i := 0; i < 3; i++ {
		payloadBytes, err := json.Marshal(map[string]interface{}{"value": fmt.Sprintf("sub-%d.example.com", i)})
		if err != nil {
			t.Fatalf("marshal payload: %v", err)
		}
		row := models.AttackChainResult{
			ExecutionDBID: record.ID,
			ExecutionUID:  record.ExecUID,
			ProjectID:     record.ProjectID,
			ChainID:       record.ChainID,
			NodeID:        "node-subdomain",
			DataType:      "subdomain_result",
			ResultKey:     fmt.Sprintf("sub-%d", i),
			ResultHash:    fmt.Sprintf("hash-%d", i),
			Payload:       string(payloadBytes),
			CreatedAt:     time.Date(2026, 5, 7, 8, i, 0, 0, time.UTC),
		}
		if err := db.Create(&row).Error; err != nil {
			t.Fatalf("seed result row: %v", err)
		}
	}

	countRecorder := httptest.NewRecorder()
	countCtx, _ := gin.CreateTestContext(countRecorder)
	countCtx.Request = httptest.NewRequest(http.MethodGet, "/api/v1/executions/exec_results_paged_1/results?data_type=subdomain_result&count_only=1", nil)
	countCtx.Request.URL.RawQuery = "data_type=subdomain_result&count_only=1"
	countCtx.Params = gin.Params{{Key: "execution_id", Value: "exec_results_paged_1"}}

	handler.GetExecutionResults(countCtx)

	if countRecorder.Code != http.StatusOK {
		t.Fatalf("expected count status 200, got %d body %s", countRecorder.Code, countRecorder.Body.String())
	}
	var countResponse struct {
		Success bool `json:"success"`
		Data    struct {
			Items     []json.RawMessage `json:"items"`
			Total     int               `json:"total"`
			CountOnly bool              `json:"count_only"`
		} `json:"data"`
	}
	if err := json.Unmarshal(countRecorder.Body.Bytes(), &countResponse); err != nil {
		t.Fatalf("decode count response: %v", err)
	}
	if !countResponse.Success || !countResponse.Data.CountOnly || countResponse.Data.Total != 3 || len(countResponse.Data.Items) != 0 {
		t.Fatalf("unexpected count response: %s", countRecorder.Body.String())
	}

	pageRecorder := httptest.NewRecorder()
	pageCtx, _ := gin.CreateTestContext(pageRecorder)
	pageCtx.Request = httptest.NewRequest(http.MethodGet, "/api/v1/executions/exec_results_paged_1/results?data_type=subdomain_result&limit=2", nil)
	pageCtx.Request.URL.RawQuery = "data_type=subdomain_result&limit=2"
	pageCtx.Params = gin.Params{{Key: "execution_id", Value: "exec_results_paged_1"}}

	handler.GetExecutionResults(pageCtx)

	if pageRecorder.Code != http.StatusOK {
		t.Fatalf("expected page status 200, got %d body %s", pageRecorder.Code, pageRecorder.Body.String())
	}
	var pageResponse struct {
		Success bool `json:"success"`
		Data    struct {
			Items []struct {
				ID uint `json:"id"`
			} `json:"items"`
			Total      int  `json:"total"`
			NextCursor uint `json:"next_cursor"`
			HasMore    bool `json:"has_more"`
		} `json:"data"`
	}
	if err := json.Unmarshal(pageRecorder.Body.Bytes(), &pageResponse); err != nil {
		t.Fatalf("decode page response: %v", err)
	}
	if !pageResponse.Success || pageResponse.Data.Total != 3 || len(pageResponse.Data.Items) != 2 || !pageResponse.Data.HasMore {
		t.Fatalf("unexpected page response: %s", pageRecorder.Body.String())
	}
	if pageResponse.Data.NextCursor != pageResponse.Data.Items[1].ID {
		t.Fatalf("expected next cursor to be second row id, got cursor=%d item=%d", pageResponse.Data.NextCursor, pageResponse.Data.Items[1].ID)
	}
}

func TestCreateExecutionResultsExportWritesCSV(t *testing.T) {
	gin.SetMode(gin.TestMode)

	db := openAttackChainIncrementalTestDB(t)
	handler := NewAttackChainHandler(db)

	record := models.AttackExecution{
		ExecUID:   "exec_results_export_1",
		ProjectID: 18,
		ChainID:   7,
		Status:    "completed",
		CreatedAt: time.Date(2026, 5, 7, 9, 0, 0, 0, time.UTC),
		UpdatedAt: time.Date(2026, 5, 7, 9, 1, 0, 0, time.UTC),
	}
	if err := db.Create(&record).Error; err != nil {
		t.Fatalf("seed attack execution: %v", err)
	}

	for i := 0; i < 2; i++ {
		payload := map[string]interface{}{
			"subdomain": fmt.Sprintf("sub-%d.example.com", i),
			"value":     fmt.Sprintf("sub-%d.example.com", i),
		}
		if i == 0 {
			payload["formula"] = "=cmd|' /C calc'!A0"
		}
		if i == 1 {
			payload["late_field"] = "kept-in-payload-json"
		}
		payloadBytes, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal payload: %v", err)
		}
		row := models.AttackChainResult{
			ExecutionDBID: record.ID,
			ExecutionUID:  record.ExecUID,
			ProjectID:     record.ProjectID,
			ChainID:       record.ChainID,
			NodeID:        "node-subdomain",
			ToolName:      "subfinder",
			DataType:      "subdomain_result",
			ResultKey:     fmt.Sprintf("sub-%d", i),
			ResultHash:    fmt.Sprintf("export-hash-%d", i),
			ResultValue:   fmt.Sprintf("sub-%d.example.com", i),
			Payload:       string(payloadBytes),
			CreatedAt:     time.Date(2026, 5, 7, 9, i, 0, 0, time.UTC),
		}
		if err := db.Create(&row).Error; err != nil {
			t.Fatalf("seed result row: %v", err)
		}
	}

	createRecorder := httptest.NewRecorder()
	createCtx, _ := gin.CreateTestContext(createRecorder)
	createCtx.Request = httptest.NewRequest(http.MethodPost, "/api/v1/executions/exec_results_export_1/results/export?data_type=subdomain_result", nil)
	createCtx.Request.URL.RawQuery = "data_type=subdomain_result"
	createCtx.Params = gin.Params{{Key: "execution_id", Value: "exec_results_export_1"}}

	handler.CreateExecutionResultsExport(createCtx)

	if createRecorder.Code != http.StatusOK {
		t.Fatalf("expected create status 200, got %d body %s", createRecorder.Code, createRecorder.Body.String())
	}

	var createResponse struct {
		Success bool `json:"success"`
		Data    struct {
			JobID     string `json:"job_id"`
			Status    string `json:"status"`
			Total     int64  `json:"total"`
			Processed int64  `json:"processed"`
		} `json:"data"`
	}
	if err := json.Unmarshal(createRecorder.Body.Bytes(), &createResponse); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	if !createResponse.Success || createResponse.Data.JobID == "" || createResponse.Data.Total != 2 {
		t.Fatalf("unexpected create response: %s", createRecorder.Body.String())
	}

	readerHandler := NewAttackChainHandler(db)
	var job *executionResultExportJob
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		candidate, ok := readerHandler.getExecutionResultExportJob(createResponse.Data.JobID)
		if ok {
			job = candidate
			if candidate.Status == "completed" {
				break
			}
			if candidate.Status == "failed" || candidate.Status == "cancelled" {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if job == nil {
		t.Fatalf("expected export job to exist")
	}
	if job.Status != "completed" || job.Processed != 2 {
		t.Fatalf("expected completed export job, got status=%s processed=%d error=%s", job.Status, job.Processed, job.Error)
	}
	defer os.Remove(job.filePath)

	downloadRecorder := httptest.NewRecorder()
	downloadCtx, _ := gin.CreateTestContext(downloadRecorder)
	downloadCtx.Request = httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/v1/executions/exec_results_export_1/results/export/%s/download", createResponse.Data.JobID), nil)
	downloadCtx.Params = gin.Params{
		{Key: "execution_id", Value: "exec_results_export_1"},
		{Key: "job_id", Value: createResponse.Data.JobID},
	}

	readerHandler.DownloadExecutionResultsExport(downloadCtx)

	if downloadRecorder.Code != http.StatusOK {
		t.Fatalf("expected download status 200, got %d body %s", downloadRecorder.Code, downloadRecorder.Body.String())
	}
	body := downloadRecorder.Body.String()
	if !strings.Contains(body, "subdomain") || !strings.Contains(body, "sub-0.example.com") {
		t.Fatalf("expected CSV body to contain header and row, got %q", body)
	}
	records := parseExportCSV(t, body)
	if len(records) != 3 {
		t.Fatalf("expected header plus 2 records, got %d rows: %q", len(records), body)
	}
	header := records[0]
	headerIndex := map[string]int{}
	for i, field := range header {
		headerIndex[field] = i
	}
	for _, field := range []string{"payload_json", "formula", "late_field"} {
		if _, ok := headerIndex[field]; !ok {
			t.Fatalf("expected CSV header to contain %s, got %v", field, header)
		}
	}
	if records[1][headerIndex["formula"]] != "'=cmd|' /C calc'!A0" {
		t.Fatalf("expected formula cell to be escaped, got %q", records[1][headerIndex["formula"]])
	}
	if records[2][headerIndex["late_field"]] != "kept-in-payload-json" {
		t.Fatalf("expected late payload field to be exported, got %q", records[2][headerIndex["late_field"]])
	}
	if !strings.Contains(records[2][headerIndex["payload_json"]], "late_field") {
		t.Fatalf("expected payload_json fallback to keep late_field, got %q", records[2][headerIndex["payload_json"]])
	}
}

func parseExportCSV(t *testing.T, body string) [][]string {
	t.Helper()
	body = strings.TrimPrefix(body, "\ufeff")
	reader := csv.NewReader(strings.NewReader(body))
	records, err := reader.ReadAll()
	if err != nil && err != io.EOF {
		t.Fatalf("parse export CSV: %v body=%q", err, body)
	}
	return records
}

func TestExecutionResultsExportStatusDownloadAndCancelSurviveHandlerInstance(t *testing.T) {
	gin.SetMode(gin.TestMode)

	db := openAttackChainIncrementalTestDB(t)
	createdAt := time.Now().Add(-1 * time.Minute)
	completedAt := createdAt.Add(time.Minute)
	file, err := os.CreateTemp("", "persisted-export-*.csv")
	if err != nil {
		t.Fatalf("create temp export: %v", err)
	}
	if _, err := file.WriteString("subdomain,value\nsub.example.com,sub.example.com\n"); err != nil {
		t.Fatalf("write temp export: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatalf("close temp export: %v", err)
	}
	defer os.Remove(file.Name())

	completedJob := models.AttackChainExportJob{
		ID:          "export_persisted_completed",
		ExecutionID: "exec_persisted_export_1",
		DataType:    "subdomain_result",
		Status:      "completed",
		Total:       1,
		Processed:   1,
		FileName:    "subdomain_result_exec_persisted_export_1.csv",
		FilePath:    file.Name(),
		CreatedAt:   createdAt,
		UpdatedAt:   completedAt,
		CompletedAt: &completedAt,
	}
	runningJob := models.AttackChainExportJob{
		ID:          "export_persisted_running",
		ExecutionID: "exec_persisted_export_1",
		DataType:    "subdomain_result",
		Status:      "running",
		Total:       10,
		Processed:   3,
		FileName:    "running.csv",
		FilePath:    file.Name(),
		CreatedAt:   createdAt,
		UpdatedAt:   createdAt,
	}
	if err := db.Create(&completedJob).Error; err != nil {
		t.Fatalf("seed completed export job: %v", err)
	}
	if err := db.Create(&runningJob).Error; err != nil {
		t.Fatalf("seed running export job: %v", err)
	}

	freshHandler := NewAttackChainHandler(db)
	statusRecorder := httptest.NewRecorder()
	statusCtx, _ := gin.CreateTestContext(statusRecorder)
	statusCtx.Request = httptest.NewRequest(http.MethodGet, "/api/v1/executions/exec_persisted_export_1/results/export/export_persisted_completed", nil)
	statusCtx.Params = gin.Params{
		{Key: "execution_id", Value: "exec_persisted_export_1"},
		{Key: "job_id", Value: "export_persisted_completed"},
	}

	freshHandler.GetExecutionResultsExportStatus(statusCtx)

	if statusRecorder.Code != http.StatusOK {
		t.Fatalf("expected persisted status 200, got %d body %s", statusRecorder.Code, statusRecorder.Body.String())
	}
	if !strings.Contains(statusRecorder.Body.String(), "completed") || !strings.Contains(statusRecorder.Body.String(), "export_persisted_completed") {
		t.Fatalf("expected persisted job payload, got %s", statusRecorder.Body.String())
	}

	downloadRecorder := httptest.NewRecorder()
	downloadCtx, _ := gin.CreateTestContext(downloadRecorder)
	downloadCtx.Request = httptest.NewRequest(http.MethodGet, "/api/v1/executions/exec_persisted_export_1/results/export/export_persisted_completed/download", nil)
	downloadCtx.Params = gin.Params{
		{Key: "execution_id", Value: "exec_persisted_export_1"},
		{Key: "job_id", Value: "export_persisted_completed"},
	}

	freshHandler.DownloadExecutionResultsExport(downloadCtx)

	if downloadRecorder.Code != http.StatusOK {
		t.Fatalf("expected persisted download 200, got %d body %s", downloadRecorder.Code, downloadRecorder.Body.String())
	}
	if !strings.Contains(downloadRecorder.Body.String(), "sub.example.com") {
		t.Fatalf("expected persisted CSV body, got %q", downloadRecorder.Body.String())
	}

	cancelRecorder := httptest.NewRecorder()
	cancelCtx, _ := gin.CreateTestContext(cancelRecorder)
	cancelCtx.Request = httptest.NewRequest(http.MethodPost, "/api/v1/executions/exec_persisted_export_1/results/export/export_persisted_running/cancel", nil)
	cancelCtx.Params = gin.Params{
		{Key: "execution_id", Value: "exec_persisted_export_1"},
		{Key: "job_id", Value: "export_persisted_running"},
	}

	freshHandler.CancelExecutionResultsExport(cancelCtx)

	if cancelRecorder.Code != http.StatusOK {
		t.Fatalf("expected persisted cancel 200, got %d body %s", cancelRecorder.Code, cancelRecorder.Body.String())
	}
	var refreshed models.AttackChainExportJob
	if err := db.Where("id = ?", "export_persisted_running").First(&refreshed).Error; err != nil {
		t.Fatalf("load cancelled job: %v", err)
	}
	if refreshed.Status != "cancelled" || refreshed.Processed != 3 || refreshed.Total != 10 {
		t.Fatalf("expected cancelled persisted job with progress intact, got status=%s processed=%d total=%d", refreshed.Status, refreshed.Processed, refreshed.Total)
	}
}

func TestNewAttackChainHandlerOnlyFailsStaleRunningExportJobs(t *testing.T) {
	gin.SetMode(gin.TestMode)

	db := openAttackChainIncrementalTestDB(t)
	now := time.Now()
	recentJob := models.AttackChainExportJob{
		ID:          "export_recent_running",
		ExecutionID: "exec_stale_export_1",
		DataType:    "subdomain_result",
		Status:      "running",
		Total:       10,
		Processed:   2,
		CreatedAt:   now.Add(-1 * time.Minute),
		UpdatedAt:   now.Add(-1 * time.Minute),
	}
	staleJob := models.AttackChainExportJob{
		ID:          "export_stale_running",
		ExecutionID: "exec_stale_export_1",
		DataType:    "subdomain_result",
		Status:      "running",
		Total:       10,
		Processed:   4,
		CreatedAt:   now.Add(-30 * time.Minute),
		UpdatedAt:   now.Add(-30 * time.Minute),
	}
	if err := db.Create(&recentJob).Error; err != nil {
		t.Fatalf("seed recent running export job: %v", err)
	}
	if err := db.Create(&staleJob).Error; err != nil {
		t.Fatalf("seed stale running export job: %v", err)
	}

	_ = NewAttackChainHandler(db)

	var refreshedRecent, refreshedStale models.AttackChainExportJob
	if err := db.Where("id = ?", recentJob.ID).First(&refreshedRecent).Error; err != nil {
		t.Fatalf("load recent job: %v", err)
	}
	if err := db.Where("id = ?", staleJob.ID).First(&refreshedStale).Error; err != nil {
		t.Fatalf("load stale job: %v", err)
	}
	if refreshedRecent.Status != "running" {
		t.Fatalf("expected recent running job to survive handler init, got %s", refreshedRecent.Status)
	}
	if refreshedStale.Status != "failed" || !strings.Contains(refreshedStale.Error, "服务已重启") {
		t.Fatalf("expected stale running job to be failed, got status=%s error=%q", refreshedStale.Status, refreshedStale.Error)
	}
}
