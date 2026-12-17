package services

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hibiken/asynq"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"

	"yokantest2/internal/models"
	"yokantest2/internal/taskqueue"
)

type completingFileLeakEnqueuer struct {
	t        *testing.T
	db       *gorm.DB
	calls    int
	taskType string
	payload  taskqueue.FileLeakScanPayload
}

func (e *completingFileLeakEnqueuer) EnqueueTask(taskType string, payload []byte, opts ...asynq.Option) (*asynq.TaskInfo, error) {
	e.calls++
	e.taskType = taskType
	if err := json.Unmarshal(payload, &e.payload); err != nil {
		e.t.Fatalf("unmarshal file leak payload: %v", err)
	}
	if e.payload.TaskID == 0 {
		e.t.Fatal("payload task_id must be set before enqueue")
	}
	if len(e.payload.TargetURLs) == 0 {
		e.t.Fatal("payload must include target URLs")
	}
	resultURL := e.payload.TargetURLs[0] + "/.env"
	if err := e.db.Create(&models.FileLeakResult{
		TaskID:      e.payload.TaskID,
		URL:         resultURL,
		FilePath:    "/.env",
		FullURL:     resultURL,
		FileType:    "config",
		Source:      "smart_dict",
		RiskLevel:   "high",
		IsVerified:  true,
		StatusCode:  http.StatusOK,
		ContentType: "text/plain",
		ContentSize: 64,
	}).Error; err != nil {
		e.t.Fatalf("insert file leak result: %v", err)
	}
	if err := e.db.Model(&models.FileLeakScanTask{}).Where("id = ?", e.payload.TaskID).Updates(map[string]interface{}{
		"status":         "completed",
		"progress":       100,
		"verified_paths": 1,
	}).Error; err != nil {
		e.t.Fatalf("complete file leak task: %v", err)
	}
	return nil, nil
}

func newAttackChainFileLeakTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file::memory:?cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if err := db.AutoMigrate(
		&models.Tool{},
		&models.AttackExecution{},
		&models.AttackExecutionStep{},
		&models.FileLeakScanTask{},
		&models.FileLeakResult{},
	); err != nil {
		t.Fatalf("auto migrate: %v", err)
	}
	return db
}

func newMinimalAttackChainExecutor(db *gorm.DB) *AttackChainExecutor {
	return &AttackChainExecutor{
		db:                    db,
		executions:            make(map[string]*ExecutionContext),
		incrementalUpdateChan: make(chan IncrementalUpdate, 8),
		subscribers:           make(map[string]map[chan IncrementalUpdate]struct{}),
		subscriberLastActive:  make(map[string]map[chan IncrementalUpdate]time.Time),
		httpClientPool:        make(map[time.Duration]*http.Client),
		toolCache:             make(map[string]*toolCacheEntry),
		updateBatchBuffer:     make(map[string][]IncrementalUpdate),
	}
}

func TestBuildAttackChainFileLeakPayloadKeepsLegacyDefaultsAndCaps(t *testing.T) {
	payload := buildAttackChainFileLeakPayload(12, []string{"https://a.example", "https://a.example"}, map[string]interface{}{
		"scan_modes":           `["backup","smart_dict"]`,
		"concurrency":          "999",
		"global_concurrency":   250,
		"target_timeout":       7200,
		"timeout":              "12",
		"verify_files":         "false",
		"exclude_extensions":   ".png,.jpg",
		"exclude_status_codes": []interface{}{float64(404), "500", "404"},
	}, &models.Tool{Timeout: 8}, 0)

	if payload.TaskID != 12 {
		t.Fatalf("task id = %d, want 12", payload.TaskID)
	}
	if len(payload.TargetURLs) != 1 || payload.TargetURLs[0] != "https://a.example" {
		t.Fatalf("target URLs were not deduped: %#v", payload.TargetURLs)
	}
	if got := payload.ScanModes; len(got) != 2 || got[0] != "backup" || got[1] != "smart_dict" {
		t.Fatalf("scan modes = %#v", got)
	}
	if payload.Concurrency != 500 || payload.GlobalConcurrency != 200 || payload.TargetTimeout != 3600 {
		t.Fatalf("expected capped concurrency/global/target timeout, got %+v", payload)
	}
	if payload.RequestTimeout != 12 {
		t.Fatalf("request timeout = %d, want 12", payload.RequestTimeout)
	}
	if payload.VerifyFiles {
		t.Fatalf("verify_files=false should be preserved")
	}
	if payload.EnableAIFilter {
		t.Fatalf("attack-chain file leak payload must force AI filter off")
	}
	if len(payload.ExcludeStatusCodes) != 2 || payload.ExcludeStatusCodes[0] != 404 || payload.ExcludeStatusCodes[1] != 500 {
		t.Fatalf("exclude status codes = %#v", payload.ExcludeStatusCodes)
	}
}

func TestExecuteRealToolAPIFileLeakUsesWorkerQueueAndDoesNotCallToolHTTPAPI(t *testing.T) {
	db := newAttackChainFileLeakTestDB(t)
	if err := db.Create(&models.Tool{
		Name:              "智能文件泄露扫描",
		Module:            "file_leak",
		Command:           "internal",
		ExecutionType:     "internal_api",
		Enabled:           true,
		Timeout:           8,
		Parameters:        `{"exclude_status_codes":[404],"exclude_extensions":[".png"]}`,
		AcceptedDataTypes: `["alive_url"]`,
		OutputDataTypes:   `["file_leak_result"]`,
	}).Error; err != nil {
		t.Fatalf("create tool: %v", err)
	}

	var httpCalls int32
	apiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&httpCalls, 1)
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"success":false,"message":"sync path should not be called"}`))
	}))
	defer apiServer.Close()
	t.Setenv("INTERNAL_API_BASE_URL", apiServer.URL)

	enqueuer := &completingFileLeakEnqueuer{t: t, db: db}
	executor := newMinimalAttackChainExecutor(db)
	executor.TaskEnqueuer = enqueuer
	execution := &ExecutionContext{ID: "exec-file-leak", ProjectID: 54}
	node := &ToolNodeExecution{
		ID:            "node-file-leak",
		Name:          "智能文件泄露扫描",
		AcceptedTypes: []string{"alive_url"},
		Config: map[string]interface{}{
			"concurrency": 3,
		},
	}

	data, output, coreParams, err := executor.executeRealToolAPI(context.Background(), execution, node, []interface{}{
		map[string]interface{}{"type": "alive_url", "url": "https://target.example"},
	})
	if err != nil {
		t.Fatalf("executeRealToolAPI error: %v", err)
	}
	if atomic.LoadInt32(&httpCalls) != 0 {
		t.Fatalf("file leak attack-chain path must not call /tools/execute, got %d HTTP calls", httpCalls)
	}
	if enqueuer.calls != 1 || enqueuer.taskType != taskqueue.TypeFileLeakScan {
		t.Fatalf("expected one file leak enqueue, got calls=%d type=%s", enqueuer.calls, enqueuer.taskType)
	}
	if enqueuer.payload.Concurrency != 3 {
		t.Fatalf("node concurrency override not propagated: %+v", enqueuer.payload)
	}
	if enqueuer.payload.EnableAIFilter {
		t.Fatalf("attack-chain file leak worker payload must force AI filter off")
	}
	if len(data) != 1 {
		t.Fatalf("expected one recovered file leak result, got %d: %#v", len(data), data)
	}
	item, ok := data[0].(map[string]interface{})
	if !ok {
		t.Fatalf("expected map result, got %T", data[0])
	}
	if item["type"] != "file_leak_result" || item["full_url"] != "https://target.example/.env" {
		t.Fatalf("unexpected file leak result: %#v", item)
	}
	if output != "https://target.example/.env" {
		t.Fatalf("output = %q", output)
	}
	if coreParams["urls"] == "" {
		t.Fatalf("core input params should preserve urls: %#v", coreParams)
	}

	var task models.FileLeakScanTask
	if err := db.First(&task, enqueuer.payload.TaskID).Error; err != nil {
		t.Fatalf("load child task: %v", err)
	}
	if task.TaskSource != "attack_chain" || task.ParentTaskID != execution.ID || !task.Hidden || task.ProjectID != 54 || task.Status != "completed" {
		t.Fatalf("unexpected child task metadata: %+v", task)
	}
}

func TestExecuteSingleNodePersistsFailedNodeStatus(t *testing.T) {
	db := newAttackChainFileLeakTestDB(t)
	record := models.AttackExecution{
		ExecUID:    "exec-failed-node",
		ChainID:    1,
		ChainName:  "test",
		Target:     "example.com",
		Status:     "running",
		TotalSteps: 1,
	}
	if err := db.Create(&record).Error; err != nil {
		t.Fatalf("create execution record: %v", err)
	}

	executor := newMinimalAttackChainExecutor(db)
	execution := &ExecutionContext{
		ID:          "exec-failed-node",
		DBRecordID:  record.ID,
		Status:      "running",
		TotalSteps:  1,
		NodeResults: make(map[string]*NodeResult),
		Nodes: []ToolNodeExecution{{
			ID:     "missing-tool-node",
			Name:   "不存在的工具",
			Status: "pending",
		}},
	}

	_, err := executor.executeSingleNode(context.Background(), execution, &execution.Nodes[0], []interface{}{"example.com"})
	if err == nil {
		t.Fatal("expected missing tool to fail")
	}

	var refreshed models.AttackExecution
	if err := db.First(&refreshed, record.ID).Error; err != nil {
		t.Fatalf("reload execution: %v", err)
	}
	var snapshot struct {
		Nodes []ToolNodeExecution `json:"nodes"`
	}
	if err := json.Unmarshal([]byte(refreshed.Results), &snapshot); err != nil {
		t.Fatalf("unmarshal persisted nodes: %v; raw=%s", err, refreshed.Results)
	}
	if len(snapshot.Nodes) != 1 || snapshot.Nodes[0].Status != "failed" || snapshot.Nodes[0].Error == "" || snapshot.Nodes[0].EndTime == nil {
		t.Fatalf("failed node status was not persisted: %#v", snapshot.Nodes)
	}
	var step models.AttackExecutionStep
	if err := db.Where("execution_id = ?", record.ID).First(&step).Error; err != nil {
		t.Fatalf("expected failed node step record: %v", err)
	}
	if step.ToolName != "不存在的工具" || step.Status != "failed" || step.StartTime == nil || step.EndTime == nil || step.ErrorMessage == "" {
		t.Fatalf("unexpected failed step record: %+v", step)
	}
	if !strings.Contains(step.InputData, `"count":1`) || !strings.Contains(step.InputData, "missing-tool-node") {
		t.Fatalf("step input summary missing count/node id: %s", step.InputData)
	}
}
