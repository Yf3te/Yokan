package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/hibiken/asynq"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"

	"yokantest2/internal/models"
	"yokantest2/internal/taskqueue"
)

type recordingFileLeakEnqueuer struct {
	taskType string
	payload  []byte
	calls    int
}

func (e *recordingFileLeakEnqueuer) EnqueueTask(taskType string, payload []byte, opts ...asynq.Option) (*asynq.TaskInfo, error) {
	e.calls++
	e.taskType = taskType
	e.payload = append([]byte(nil), payload...)
	return &asynq.TaskInfo{ID: fmt.Sprintf("test-file-leak-recovery-%d", e.calls), Queue: "critical"}, nil
}

func TestFileLeakSchemaRepairAddsFinalURLColumn(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:file_leak_schema?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite db: %v", err)
	}
	if err := db.Exec(`
		CREATE TABLE file_leak_scan_tasks (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			created_at DATETIME,
			updated_at DATETIME,
			deleted_at DATETIME,
			task_name TEXT,
			target_url TEXT NOT NULL,
			status TEXT DEFAULT 'pending'
		)
	`).Error; err != nil {
		t.Fatalf("create legacy table: %v", err)
	}

	h := &FileLeakHandler{db: db}
	if err := h.ensureFileLeakSchema(); err != nil {
		t.Fatalf("ensure file leak schema: %v", err)
	}

	if !db.Migrator().HasColumn(&models.FileLeakScanTask{}, "final_url") {
		t.Fatal("expected final_url column to exist after schema repair")
	}

	task := models.FileLeakScanTask{
		TaskName:  "t",
		TargetURL: "http://example.test",
		FinalURL:  "http://example.test/login",
		Status:    "running",
	}
	if err := db.Create(&task).Error; err != nil {
		t.Fatalf("create task after repair: %v", err)
	}
}

func TestFileLeakTaskResultsUsesIDCursorWithoutDroppingSameMillisecondRows(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, err := gorm.Open(sqlite.Open(fmt.Sprintf("file:%s?mode=memory&cache=shared", t.Name())), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite db: %v", err)
	}
	if err := db.AutoMigrate(&models.FileLeakScanTask{}, &models.FileLeakResult{}); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	task := models.FileLeakScanTask{TaskName: "cursor", TargetURL: "http://example.test", Status: "running"}
	if err := db.Create(&task).Error; err != nil {
		t.Fatalf("create task: %v", err)
	}
	sameTime := time.UnixMilli(1778825629000)
	for i := 0; i < 3; i++ {
		result := models.FileLeakResult{
			TaskID:      task.ID,
			URL:         fmt.Sprintf("http://example.test/%d", i),
			FullURL:     fmt.Sprintf("http://example.test/%d", i),
			FilePath:    fmt.Sprintf("/%d", i),
			Source:      "test",
			RiskLevel:   "low",
			StatusCode:  200,
			ContentSize: 10,
			CreatedAt:   sameTime,
			UpdatedAt:   sameTime,
		}
		if err := db.Create(&result).Error; err != nil {
			t.Fatalf("create result %d: %v", i, err)
		}
	}

	h := &FileLeakHandler{db: db}
	router := gin.New()
	router.GET("/file-leak/tasks/:id/results", h.GetTaskResults)

	type responseBody struct {
		Code int `json:"code"`
		Data struct {
			Results []models.FileLeakResult `json:"results"`
			NextID  uint64                  `json:"next_id"`
			HasMore bool                    `json:"has_more"`
		} `json:"data"`
	}

	firstReq := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/file-leak/tasks/%d/results?limit=2", task.ID), nil)
	firstRec := httptest.NewRecorder()
	router.ServeHTTP(firstRec, firstReq)
	if firstRec.Code != http.StatusOK {
		t.Fatalf("first page status=%d body=%s", firstRec.Code, firstRec.Body.String())
	}
	var first responseBody
	if err := json.Unmarshal(firstRec.Body.Bytes(), &first); err != nil {
		t.Fatalf("decode first page: %v", err)
	}
	if got := len(first.Data.Results); got != 2 {
		t.Fatalf("first page results=%d, want 2", got)
	}
	if !first.Data.HasMore {
		t.Fatal("first page should report has_more")
	}
	if first.Data.NextID == 0 {
		t.Fatal("first page next_id should advance")
	}

	secondReq := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/file-leak/tasks/%d/results?limit=2&after_id=%d&since=%d", task.ID, first.Data.NextID, sameTime.UnixMilli()), nil)
	secondRec := httptest.NewRecorder()
	router.ServeHTTP(secondRec, secondReq)
	if secondRec.Code != http.StatusOK {
		t.Fatalf("second page status=%d body=%s", secondRec.Code, secondRec.Body.String())
	}
	var second responseBody
	if err := json.Unmarshal(secondRec.Body.Bytes(), &second); err != nil {
		t.Fatalf("decode second page: %v", err)
	}
	if got := len(second.Data.Results); got != 1 {
		t.Fatalf("second page results=%d, want 1; body=%s", got, secondRec.Body.String())
	}
	if second.Data.Results[0].ID <= uint(first.Data.NextID) {
		t.Fatalf("second page did not advance by id: got id=%d after=%d", second.Data.Results[0].ID, first.Data.NextID)
	}
}

func TestFileLeakTaskResultsExcludesSoftDeletedRows(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, err := gorm.Open(sqlite.Open(fmt.Sprintf("file:%s?mode=memory&cache=shared", t.Name())), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite db: %v", err)
	}
	if err := db.AutoMigrate(&models.FileLeakScanTask{}, &models.FileLeakResult{}); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	task := models.FileLeakScanTask{TaskName: "soft-delete", TargetURL: "http://example.test", Status: "completed"}
	if err := db.Create(&task).Error; err != nil {
		t.Fatalf("create task: %v", err)
	}
	live := models.FileLeakResult{
		TaskID:      task.ID,
		URL:         "http://example.test/live",
		FullURL:     "http://example.test/live",
		FilePath:    "/live",
		Source:      "test",
		RiskLevel:   "low",
		StatusCode:  200,
		ContentSize: 10,
	}
	deleted := models.FileLeakResult{
		TaskID:      task.ID,
		URL:         "http://example.test/deleted",
		FullURL:     "http://example.test/deleted",
		FilePath:    "/deleted",
		Source:      "test",
		RiskLevel:   "low",
		StatusCode:  200,
		ContentSize: 10,
	}
	if err := db.Create(&live).Error; err != nil {
		t.Fatalf("create live result: %v", err)
	}
	if err := db.Create(&deleted).Error; err != nil {
		t.Fatalf("create deleted result: %v", err)
	}
	if err := db.Delete(&deleted).Error; err != nil {
		t.Fatalf("soft delete result: %v", err)
	}

	h := &FileLeakHandler{db: db}
	router := gin.New()
	router.GET("/file-leak/tasks/:id/results", h.GetTaskResults)

	type responseBody struct {
		Code int `json:"code"`
		Data struct {
			Results    []models.FileLeakResult `json:"results"`
			TotalCount int64                   `json:"total_count"`
		} `json:"data"`
	}

	req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/file-leak/tasks/%d/results?limit=10", task.ID), nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var body responseBody
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if got := len(body.Data.Results); got != 1 {
		t.Fatalf("results=%d, want only live row; body=%s", got, rec.Body.String())
	}
	if body.Data.Results[0].FullURL != live.FullURL {
		t.Fatalf("returned full_url=%q, want %q", body.Data.Results[0].FullURL, live.FullURL)
	}
	if body.Data.TotalCount != 1 {
		t.Fatalf("total_count=%d, want 1", body.Data.TotalCount)
	}
}

func TestFileLeakStopScanMarksStoppingUntilWorkerFinalizes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, err := gorm.Open(sqlite.Open(fmt.Sprintf("file:%s?mode=memory&cache=shared", t.Name())), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite db: %v", err)
	}
	if err := db.AutoMigrate(&models.FileLeakScanTask{}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	task := models.FileLeakScanTask{TaskName: "stop", TargetURL: "http://example.test", Status: "running", Progress: 42}
	if err := db.Create(&task).Error; err != nil {
		t.Fatalf("create task: %v", err)
	}

	h := &FileLeakHandler{db: db}
	router := gin.New()
	router.POST("/file-leak/tasks/:id/stop", h.StopScan)

	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/file-leak/tasks/%d/stop", task.ID), nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var updated models.FileLeakScanTask
	if err := db.First(&updated, task.ID).Error; err != nil {
		t.Fatalf("load updated task: %v", err)
	}
	if updated.Status != "stopping" {
		t.Fatalf("status=%q, want stopping", updated.Status)
	}
	if updated.Progress != 42 {
		t.Fatalf("progress=%d, want original progress 42 while worker flushes", updated.Progress)
	}
}

func TestFileLeakRuntimeStallReasonDetectsExpiredWorkerHeartbeat(t *testing.T) {
	now := time.Date(2026, 6, 27, 12, 11, 0, 0, time.Local)
	lastHeartbeat := now.Add(-31 * time.Minute).UnixMilli()
	task := models.FileLeakScanTask{ID: 30, Status: "running"}
	meta := map[string]string{
		"last_heartbeat_at":  fmt.Sprintf("%d", lastHeartbeat),
		"last_heartbeat_msg": "Worker 心跳：运行 320s",
	}

	reason, stalled := fileLeakRuntimeStallReason(task, meta, now)
	if !stalled {
		t.Fatal("expected stale heartbeat to be treated as a stalled worker task")
	}
	if !strings.Contains(reason, "Worker 心跳已中断") || !strings.Contains(reason, "Worker 心跳：运行 320s") {
		t.Fatalf("unexpected stall reason: %q", reason)
	}
}

func TestFileLeakRuntimeStallReasonKeepsFreshWorkerHeartbeatRunning(t *testing.T) {
	now := time.Date(2026, 6, 27, 12, 11, 0, 0, time.Local)
	task := models.FileLeakScanTask{ID: 30, Status: "running"}
	meta := map[string]string{
		"last_heartbeat_at": fmt.Sprintf("%d", now.Add(-30*time.Second).UnixMilli()),
	}

	if reason, stalled := fileLeakRuntimeStallReason(task, meta, now); stalled {
		t.Fatalf("fresh heartbeat should not be marked stalled: %q", reason)
	}
}

func TestFileLeakRuntimeStallReasonSkipsRecentlyRecoveredTask(t *testing.T) {
	now := time.Date(2026, 7, 1, 0, 6, 32, 0, time.Local)
	task := models.FileLeakScanTask{ID: 35, Status: "pending"}
	meta := map[string]string{
		"last_heartbeat_at":  fmt.Sprintf("%d", now.Add(-6*time.Minute).UnixMilli()),
		"last_heartbeat_msg": "Worker 心跳：运行 340s",
		"worker_recovery_at": fmt.Sprintf("%d", now.Add(-30*time.Second).UnixMilli()),
	}

	if reason, stalled := fileLeakRuntimeStallReason(task, meta, now); stalled {
		t.Fatalf("recently recovered task should wait for new worker heartbeat, got: %q", reason)
	}
}

func TestBuildFileLeakScanPayloadForRecoveryPreservesOriginalSnapshot(t *testing.T) {
	snapshotPayload := taskqueue.FileLeakScanPayload{
		TaskID:             99,
		TargetURLs:         []string{"https://a.example/", "https://b.example/"},
		ScanModes:          []string{"crawler"},
		MaxDepth:           4,
		Concurrency:        11,
		GlobalConcurrency:  6,
		TargetTimeout:      321,
		RequestTimeout:     12,
		VerifyFiles:        true,
		CustomDict:         []string{"/.env.local"},
		DictCategory:       "custom",
		ExcludeExtensions:  []string{"png", "jpg"},
		ExcludeStatusCodes: []int{401, 403},
		EnableAIFilter:     false,
		CustomHeaders:      "Authorization: Bearer test",
		BaseApiPath:        "/api",
		ProxyConfig: &taskqueue.ProxyConfigSnapshot{
			Configured: true,
			Enabled:    true,
			HTTPProxy:  "socks5://127.0.0.1:1080",
			HTTPSProxy: "socks5://127.0.0.1:1080",
		},
	}
	snapshot, err := json.Marshal(snapshotPayload)
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	task := models.FileLeakScanTask{
		ID:          99,
		TargetURL:   "https://fallback.example/",
		ScanModes:   `["backup"]`,
		MaxDepth:    1,
		MaxWorkers:  2,
		VerifyFiles: false,
	}

	payload := buildFileLeakScanPayloadForRecovery(task, snapshot)
	if got := strings.Join(payload.TargetURLs, ","); got != "https://a.example/,https://b.example/" {
		t.Fatalf("target urls=%q, want original snapshot targets", got)
	}
	if payload.Concurrency != 11 || payload.GlobalConcurrency != 6 || payload.TargetTimeout != 321 || payload.RequestTimeout != 12 {
		t.Fatalf("timeouts/concurrency not preserved: %#v", payload)
	}
	if payload.CustomHeaders != snapshotPayload.CustomHeaders || payload.BaseApiPath != "/api" {
		t.Fatalf("custom request settings not preserved: %#v", payload)
	}
	if len(payload.CustomDict) != 1 || payload.CustomDict[0] != "/.env.local" {
		t.Fatalf("custom dict not preserved: %#v", payload.CustomDict)
	}
	if len(payload.ExcludeStatusCodes) != 2 || payload.ExcludeStatusCodes[0] != 401 || payload.ExcludeStatusCodes[1] != 403 {
		t.Fatalf("exclude status codes not preserved: %#v", payload.ExcludeStatusCodes)
	}
	if payload.ProxyConfig == nil || !payload.ProxyConfig.Enabled || payload.ProxyConfig.HTTPProxy != "socks5://127.0.0.1:1080" {
		t.Fatalf("proxy snapshot not preserved: %#v", payload.ProxyConfig)
	}
}

func TestTryRecoverFileLeakWorkerTaskRequeuesStandaloneTask(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:file_leak_recovery?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite db: %v", err)
	}
	if err := db.AutoMigrate(&models.FileLeakScanTask{}, &models.FileLeakResult{}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	task := models.FileLeakScanTask{
		TaskName:    "recover",
		TargetURL:   "https://example.test/",
		Status:      "running",
		TaskSource:  "standalone",
		ScanModes:   `["crawler","smart_dict"]`,
		MaxDepth:    2,
		MaxWorkers:  7,
		VerifyFiles: true,
		Progress:    12,
	}
	if err := db.Create(&task).Error; err != nil {
		t.Fatalf("create task: %v", err)
	}
	enqueuer := &recordingFileLeakEnqueuer{}
	h := &FileLeakHandler{db: db, taskClient: enqueuer}
	meta := map[string]string{"last_heartbeat_at": fmt.Sprintf("%d", time.Now().Add(-6*time.Minute).UnixMilli())}

	if !h.tryRecoverFileLeakWorkerTask(&task, meta, "stalled", 3) {
		t.Fatal("expected standalone task to be recovered")
	}
	if enqueuer.calls != 1 || enqueuer.taskType != taskqueue.TypeFileLeakScan {
		t.Fatalf("enqueue calls=%d type=%q", enqueuer.calls, enqueuer.taskType)
	}
	var payload taskqueue.FileLeakScanPayload
	if err := json.Unmarshal(enqueuer.payload, &payload); err != nil {
		t.Fatalf("payload json: %v", err)
	}
	if payload.TaskID != task.ID || len(payload.TargetURLs) != 1 || payload.TargetURLs[0] != task.TargetURL {
		t.Fatalf("unexpected payload: %#v", payload)
	}
	if payload.Concurrency != 7 || payload.MaxDepth != 2 {
		t.Fatalf("payload did not preserve task settings: %#v", payload)
	}
	var updated models.FileLeakScanTask
	if err := db.First(&updated, task.ID).Error; err != nil {
		t.Fatalf("load updated task: %v", err)
	}
	if updated.Status != "pending" || updated.ErrorMsg != "" || updated.VerifiedPaths != 3 {
		t.Fatalf("unexpected recovered task: status=%q error=%q verified=%d", updated.Status, updated.ErrorMsg, updated.VerifiedPaths)
	}
}

func TestTryRecoverFileLeakWorkerTaskStopsAfterRecoveryLimit(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:file_leak_recovery_limit?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite db: %v", err)
	}
	if err := db.AutoMigrate(&models.FileLeakScanTask{}, &models.FileLeakResult{}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	task := models.FileLeakScanTask{TaskName: "recover-limit", TargetURL: "https://example.test/", Status: "running", TaskSource: "standalone"}
	if err := db.Create(&task).Error; err != nil {
		t.Fatalf("create task: %v", err)
	}
	enqueuer := &recordingFileLeakEnqueuer{}
	h := &FileLeakHandler{db: db, taskClient: enqueuer}
	meta := map[string]string{
		"last_heartbeat_at":     fmt.Sprintf("%d", time.Now().Add(-6*time.Minute).UnixMilli()),
		"worker_recovery_count": fmt.Sprintf("%d", fileLeakWorkerMaxRecoveries),
	}

	if h.tryRecoverFileLeakWorkerTask(&task, meta, "stalled", 0) {
		t.Fatal("expected recovery to stop after max recovery count")
	}
	if enqueuer.calls != 0 {
		t.Fatalf("unexpected enqueue calls=%d", enqueuer.calls)
	}
}

func TestNormalizeCreateScanRequestClampsDangerousLimits(t *testing.T) {
	enableAI := false
	req := &CreateScanRequest{
		URLs:              []string{"http://example.test"},
		MaxDepth:          999,
		Concurrency:       9999,
		GlobalConcurrency: 9999,
		TargetTimeout:     99999,
		RequestTimeout:    999,
		EnableAIFilter:    &enableAI,
	}

	_, concurrency, globalConcurrency, targetTimeout, requestTimeout, _, enableAIFilter := normalizeCreateScanRequest(req)
	if concurrency != maxFileLeakModeConcurrency {
		t.Fatalf("concurrency=%d, want %d", concurrency, maxFileLeakModeConcurrency)
	}
	if globalConcurrency != maxFileLeakGlobalConcurrency {
		t.Fatalf("globalConcurrency=%d, want %d", globalConcurrency, maxFileLeakGlobalConcurrency)
	}
	if targetTimeout != maxFileLeakTargetTimeout {
		t.Fatalf("targetTimeout=%d, want %d", targetTimeout, maxFileLeakTargetTimeout)
	}
	if requestTimeout != maxFileLeakRequestTimeout {
		t.Fatalf("requestTimeout=%d, want %d", requestTimeout, maxFileLeakRequestTimeout)
	}
	if req.MaxDepth != maxFileLeakMaxDepth {
		t.Fatalf("MaxDepth=%d, want %d", req.MaxDepth, maxFileLeakMaxDepth)
	}
	if enableAIFilter {
		t.Fatal("enableAIFilter=true, want false from explicit request")
	}
}

func TestNormalizeCreateScanRequestUsesStableFileLeakTimeoutDefault(t *testing.T) {
	req := &CreateScanRequest{
		URLs: []string{"http://example.test"},
	}

	_, _, _, targetTimeout, requestTimeout, _, _ := normalizeCreateScanRequest(req)
	if targetTimeout != 600 {
		t.Fatalf("targetTimeout=%d, want 600", targetTimeout)
	}
	if requestTimeout != 8 {
		t.Fatalf("requestTimeout=%d, want 8", requestTimeout)
	}
}
