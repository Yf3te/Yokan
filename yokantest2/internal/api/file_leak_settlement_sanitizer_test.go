package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"yokantest2/internal/models"
)

func TestSanitizeFileLeakResultsDropsScannerLogLines(t *testing.T) {
	rows := sanitizeFileLeakResults([]map[string]interface{}{
		{"type": "file_leak_result", "value": "===================="},
		{"type": "file_leak_result", "value": "🔍 智能文件泄露扫描工具"},
		{"type": "file_leak_result", "value": "📊 批量扫描模式: 26 个目标"},
		{"type": "file_leak_result", "value": "🔧 扫描模式: smart_dict, backup"},
		{"type": "file_leak_result", "value": "🔧 最大深度: 3"},
		{"type": "file_leak_result", "value": "🔧 单个请求超时: 5秒, 验证文件: true"},
		{"type": "file_leak_result", "value": "🧹 过滤后缀: [.jpg .jpeg .png .css .gif]"},
		{"type": "file_leak_result", "value": "🚫 过滤状态码: [404 403 500]"},
		{"type": "file_leak_result", "value": "🎯 [1/26] 扫描目标: https://xg.example.edu.cn"},
		{"type": "file_leak_result", "value": "✅ 扫描完成: 总结果=0"},
		{"type": "file_leak_result", "url": "https://xg.example.edu.cn"},
		{"type": "file_leak_result", "value": "https://example.com/.env", "status_code": 200},
		{"type": "file_leak_result", "target": "https://example.com", "file_path": "/.git/config", "status_code": 200},
		{"type": "file_leak_result", "url": "https://example.com", "value": "/backup.zip", "status_code": 200},
	})

	if len(rows) != 3 {
		t.Fatalf("expected only real leak rows, got %d: %#v", len(rows), rows)
	}

	want := map[string]bool{
		"https://example.com/.env":        true,
		"https://example.com/.git/config": true,
		"https://example.com/backup.zip":  true,
	}
	for _, row := range rows {
		fullURL, _ := row["full_url"].(string)
		if !want[fullURL] {
			t.Fatalf("unexpected normalized leak URL %q in %#v", fullURL, rows)
		}
		delete(want, fullURL)
	}
	if len(want) > 0 {
		t.Fatalf("missing normalized leak URLs: %#v", want)
	}
}

func TestLooksLikeFileLeakRequiresRealLeakLocation(t *testing.T) {
	if looksLikeFileLeak(map[string]interface{}{"type": "file_leak_result", "value": "🎯 [1/1] 扫描目标: https://example.com"}) {
		t.Fatalf("progress log line must not be classified as a leak")
	}
	if !looksLikeFileLeak(map[string]interface{}{"type": "file_leak_result", "value": "https://example.com/.env", "status_code": 200}) {
		t.Fatalf("real leak URL should be classified as a leak")
	}
}

func TestGetExecutionResultsFiltersFileLeakLogRows(t *testing.T) {
	gin.SetMode(gin.TestMode)

	db := openAttackChainIncrementalTestDB(t)
	handler := NewAttackChainHandler(db)
	record := models.AttackExecution{
		ExecUID:   "exec_file_leak_filtered_1",
		ProjectID: 42,
		ChainID:   7,
		Status:    "completed",
	}
	if err := db.Create(&record).Error; err != nil {
		t.Fatalf("seed execution: %v", err)
	}

	for i, payload := range []map[string]interface{}{
		{"type": "file_leak_result", "value": "🔍 智能文件泄露扫描工具"},
		{"type": "file_leak_result", "value": "🎯 [1/2] 扫描目标: https://example.com"},
		{"type": "file_leak_result", "url": "https://example.com"},
		{"type": "file_leak_result", "value": "https://example.com/.env", "status_code": 200},
		{"type": "file_leak_result", "target": "https://example.com", "file_path": "/backup.zip", "status_code": 200},
	} {
		payloadBytes, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal payload: %v", err)
		}
		row := models.AttackChainResult{
			ExecutionDBID: record.ID,
			ExecutionUID:  record.ExecUID,
			ProjectID:     record.ProjectID,
			ChainID:       record.ChainID,
			NodeID:        "node-file-leak",
			DataType:      "file_leak_result",
			ResultKey:     string(rune('a' + i)),
			ResultHash:    string(rune('a' + i)),
			Payload:       string(payloadBytes),
		}
		if err := db.Create(&row).Error; err != nil {
			t.Fatalf("seed result row: %v", err)
		}
	}

	countRecorder := httptest.NewRecorder()
	countCtx, _ := gin.CreateTestContext(countRecorder)
	countCtx.Request = httptest.NewRequest(http.MethodGet, "/api/v1/executions/exec_file_leak_filtered_1/results?data_type=file_leak_result&count_only=1", nil)
	countCtx.Request.URL.RawQuery = "data_type=file_leak_result&count_only=1"
	countCtx.Params = gin.Params{{Key: "execution_id", Value: "exec_file_leak_filtered_1"}}
	handler.GetExecutionResults(countCtx)
	if countRecorder.Code != http.StatusOK {
		t.Fatalf("expected count status 200, got %d body %s", countRecorder.Code, countRecorder.Body.String())
	}

	var countResponse struct {
		Success bool `json:"success"`
		Data    struct {
			Total int `json:"total"`
		} `json:"data"`
	}
	if err := json.Unmarshal(countRecorder.Body.Bytes(), &countResponse); err != nil {
		t.Fatalf("decode count response: %v", err)
	}
	if !countResponse.Success || countResponse.Data.Total != 2 {
		t.Fatalf("expected filtered total=2, got %s", countRecorder.Body.String())
	}

	pageRecorder := httptest.NewRecorder()
	pageCtx, _ := gin.CreateTestContext(pageRecorder)
	pageCtx.Request = httptest.NewRequest(http.MethodGet, "/api/v1/executions/exec_file_leak_filtered_1/results?data_type=file_leak_result&limit=10", nil)
	pageCtx.Request.URL.RawQuery = "data_type=file_leak_result&limit=10"
	pageCtx.Params = gin.Params{{Key: "execution_id", Value: "exec_file_leak_filtered_1"}}
	handler.GetExecutionResults(pageCtx)
	if pageRecorder.Code != http.StatusOK {
		t.Fatalf("expected page status 200, got %d body %s", pageRecorder.Code, pageRecorder.Body.String())
	}

	var pageResponse struct {
		Success bool `json:"success"`
		Data    struct {
			Items []struct {
				Payload map[string]interface{} `json:"payload"`
			} `json:"items"`
		} `json:"data"`
	}
	if err := json.Unmarshal(pageRecorder.Body.Bytes(), &pageResponse); err != nil {
		t.Fatalf("decode page response: %v", err)
	}
	if !pageResponse.Success || len(pageResponse.Data.Items) != 2 {
		t.Fatalf("expected only 2 real leak items, got %s", pageRecorder.Body.String())
	}
	for _, item := range pageResponse.Data.Items {
		if item.Payload["full_url"] == "" {
			t.Fatalf("expected normalized full_url in payload, got %#v", item.Payload)
		}
	}
}
