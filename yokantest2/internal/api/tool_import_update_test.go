package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"

	"yokantest2/internal/models"
)

func newToolImportTestDB(t *testing.T) *gorm.DB {
	t.Helper()

	dsn := fmt.Sprintf("file:%s?mode=memory&cache=shared", strings.ReplaceAll(t.Name(), "/", "_"))
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite db: %v", err)
	}
	if err := db.AutoMigrate(&models.Tool{}); err != nil {
		t.Fatalf("auto migrate tools: %v", err)
	}
	return db
}

func decodeToolImportResponse(t *testing.T, recorder *httptest.ResponseRecorder) struct {
	Success bool   `json:"success"`
	Message string `json:"message"`
	Data    struct {
		Tools []models.Tool `json:"tools"`
	} `json:"data"`
} {
	t.Helper()

	var payload struct {
		Success bool   `json:"success"`
		Message string `json:"message"`
		Data    struct {
			Tools []models.Tool `json:"tools"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode response: %v; body=%s", err, recorder.Body.String())
	}
	return payload
}

func TestUpdateToolRejectsZeroIDBeforeDBLookup(t *testing.T) {
	gin.SetMode(gin.TestMode)

	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	ctx.Params = gin.Params{gin.Param{Key: "id", Value: "0"}}
	ctx.Request = httptest.NewRequest(http.MethodPut, "/api/v1/tools/0", strings.NewReader(`{"name":"draft"}`))
	ctx.Request.Header.Set("Content-Type", "application/json")

	handler := &ToolExecutionHandler{}
	handler.UpdateTool(ctx)

	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("got status %d want %d; body=%s", recorder.Code, http.StatusBadRequest, recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), "工具ID必须是正整数") {
		t.Fatalf("expected clear invalid-id message, got %s", recorder.Body.String())
	}
}

func TestImportRemoteToolPersistsAndReturnsDBID(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Chdir(t.TempDir())

	downloadServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("#!/bin/sh\necho ok\n"))
	}))
	defer downloadServer.Close()

	db := newToolImportTestDB(t)
	handler := &ToolExecutionHandler{DB: db}

	body := strings.NewReader(fmt.Sprintf(`{"url":"%s/remote_tool"}`, downloadServer.URL))
	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	ctx.Request = httptest.NewRequest(http.MethodPost, "/api/v1/tools/import-remote", body)
	ctx.Request.Header.Set("Content-Type", "application/json")

	handler.ImportRemoteTool(ctx)

	if recorder.Code != http.StatusOK {
		t.Fatalf("got status %d want %d; body=%s", recorder.Code, http.StatusOK, recorder.Body.String())
	}

	payload := decodeToolImportResponse(t, recorder)
	if !payload.Success || len(payload.Data.Tools) != 1 {
		t.Fatalf("unexpected response: %+v body=%s", payload, recorder.Body.String())
	}
	if payload.Data.Tools[0].ID == 0 {
		t.Fatalf("remote import returned id=0: %s", recorder.Body.String())
	}
	if payload.Data.Tools[0].Path != payload.Data.Tools[0].Name {
		t.Fatalf("remote import should store relative tool path, got path=%q name=%q", payload.Data.Tools[0].Path, payload.Data.Tools[0].Name)
	}

	var persisted models.Tool
	if err := db.First(&persisted, payload.Data.Tools[0].ID).Error; err != nil {
		t.Fatalf("expected tool to be persisted with returned id: %v", err)
	}
}

func TestImportToolFolderReturnsPersistedDBID(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Chdir(t.TempDir())

	db := newToolImportTestDB(t)
	handler := &ToolExecutionHandler{DB: db}

	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	filePart, err := writer.CreateFormFile("files", "run.sh")
	if err != nil {
		t.Fatalf("create multipart file: %v", err)
	}
	if _, err := filePart.Write([]byte("#!/bin/sh\necho ok\n")); err != nil {
		t.Fatalf("write multipart file: %v", err)
	}
	if err := writer.WriteField("paths[0]", "folder_tool/run.sh"); err != nil {
		t.Fatalf("write multipart path: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close multipart writer: %v", err)
	}

	recorder := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(recorder)
	ctx.Request = httptest.NewRequest(http.MethodPost, "/api/v1/tools/import-folder", &body)
	ctx.Request.Header.Set("Content-Type", writer.FormDataContentType())

	handler.ImportToolFolder(ctx)

	if recorder.Code != http.StatusOK {
		t.Fatalf("got status %d want %d; body=%s", recorder.Code, http.StatusOK, recorder.Body.String())
	}

	payload := decodeToolImportResponse(t, recorder)
	if !payload.Success || len(payload.Data.Tools) != 1 {
		t.Fatalf("unexpected response: %+v body=%s", payload, recorder.Body.String())
	}
	if payload.Data.Tools[0].ID == 0 {
		t.Fatalf("folder import returned id=0: %s", recorder.Body.String())
	}
}

func TestExternalFastDebugResultTruncatesPayloadAndKeepsMetadata(t *testing.T) {
	params := map[string]interface{}{
		"_debug_output_limit": 1024,
	}
	output := strings.Repeat("A", 4096)

	result := buildExternalFastDebugResult(true, "ok", output, "tool -h", 150*time.Millisecond, "", params, false)

	if got := result["success"]; got != true {
		t.Fatalf("success = %#v, want true", got)
	}
	if got := result["output_truncated"]; got != true {
		t.Fatalf("output_truncated = %#v, want true", got)
	}
	if got := result["output_total_bytes"]; got != 4096 {
		t.Fatalf("output_total_bytes = %#v, want 4096", got)
	}
	outputPreview, ok := result["output"].(string)
	if !ok || len(outputPreview) >= len(output) {
		t.Fatalf("expected shortened output preview, got len=%d ok=%v", len(outputPreview), ok)
	}
	if !strings.Contains(outputPreview, "输出已截断") {
		t.Fatalf("expected truncation marker, got %q", outputPreview)
	}
}

func TestResolveExternalToolTimeoutCapsDebugRuns(t *testing.T) {
	tool := &models.Tool{Timeout: 86400}
	params := map[string]interface{}{}

	if got := resolveExternalToolTimeout(tool, params, true); got != 300*time.Second {
		t.Fatalf("debug timeout = %s, want 300s cap", got)
	}

	params["timeout"] = 45
	if got := resolveExternalToolTimeout(tool, params, true); got != 45*time.Second {
		t.Fatalf("explicit debug timeout = %s, want 45s", got)
	}
}
