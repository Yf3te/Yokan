package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/hibiken/asynq"
	"gorm.io/gorm"

	"yokantest2/internal/database"
	"yokantest2/internal/models"
	"yokantest2/internal/services"
	"yokantest2/internal/taskqueue"
	"yokantest2/internal/utils"
)

// FileLeakHandler 处理文件泄露扫描相关接口
type FileLeakHandler struct {
	db         *gorm.DB
	scanner    *services.FileLeakScanner
	taskClient taskqueue.TaskEnqueuer
	// 🔥 运行中任务的取消函数，keyed by task ID（仅本地降级执行时使用）
	cancelMu sync.RWMutex
	cancels  map[uint]context.CancelFunc
}

func NewFileLeakHandler(db *gorm.DB, taskClient ...taskqueue.TaskEnqueuer) *FileLeakHandler {
	var enqueuer taskqueue.TaskEnqueuer
	if len(taskClient) > 0 {
		enqueuer = taskClient[0]
	}
	return &FileLeakHandler{
		db:         db,
		scanner:    services.NewFileLeakScanner(db),
		taskClient: enqueuer,
		cancels:    make(map[uint]context.CancelFunc),
	}
}

type CreateScanRequest struct {
	TaskName           string   `json:"task_name"`
	URLs               []string `json:"urls"`        // 批量URL（优先）
	TargetURL          string   `json:"target_url"`  // 单个URL（兼容旧版）
	URL                string   `json:"url"`         // 单个URL（兼容）
	ScanModes          []string `json:"scan_modes"`  // 扫描模式列表
	MaxDepth           int      `json:"max_depth"`   // 爬虫深度
	Concurrency        int      `json:"concurrency"` // 模式内并发（验证等）
	MaxWorkers         int      `json:"max_workers"` // 旧字段，兼容
	Threads            int      `json:"threads"`     // 旧字段，兼容
	RequestTimeout     int      `json:"request_timeout"`
	Timeout            int      `json:"timeout"` // 旧字段，兼容
	VerifyFiles        bool     `json:"verify_files"`
	ProjectID          uint     `json:"project_id"`
	CustomDict         []string `json:"custom_dict"`
	DictCategory       string   `json:"dict_category"`
	GlobalConcurrency  int      `json:"global_concurrency"` // 全局目标并发
	TargetTimeout      int      `json:"target_timeout"`     // 单目标总超时（秒）
	ExcludeExtensions  []string `json:"exclude_extensions"`
	ExcludeStatusCodes []int    `json:"exclude_status_codes"` // 需要过滤的状态码
	EnableAIFilter     *bool    `json:"enable_ai_filter"`     // 🔥 是否启用AI智能过滤（默认true）
	CustomHeaders      string   `json:"custom_headers"`       // 🔥 自定义请求头（每行一个，格式：Header-Name: value）
	BaseApiPath        string   `json:"base_api_path"`        // 🔥 Base API 路径（拼接在基础 URL 后面）
}

const (
	maxFileLeakModeConcurrency   = 500
	maxFileLeakGlobalConcurrency = 200
	maxFileLeakTargetTimeout     = 3600
	maxFileLeakRequestTimeout    = 60
	maxFileLeakMaxDepth          = 10
	fileLeakWorkerHeartbeatStale = 5 * time.Minute
	fileLeakWorkerMaxRecoveries  = 2
)

type FileLeakReplayRequest struct {
	TaskID     uint   `json:"task_id"`
	RequestRaw string `json:"request_raw"`
	DefaultURL string `json:"default_url"`
	TimeoutMS  int    `json:"timeout_ms"`
	Save       bool   `json:"save"`
}

type FileLeakReplayFuzzRequest struct {
	RequestRaw  string   `json:"request_raw"`
	DefaultURL  string   `json:"default_url"`
	Payloads    []string `json:"payloads"`
	Concurrency int      `json:"concurrency"`
	TimeoutMS   int      `json:"timeout_ms"`
	MaxRawBytes int      `json:"max_raw_bytes"` // 限制每条返回的 raw 大小（保护前端）
}

type FileLeakReplayFuzzItem struct {
	Payload     string `json:"payload"`
	ParsedURL   string `json:"parsed_url"`
	StatusCode  int    `json:"status_code"`
	DurationMS  int64  `json:"duration_ms"`
	Truncated   bool   `json:"truncated"`
	RequestRaw  string `json:"request_raw"`
	ResponseRaw string `json:"response_raw"`
	Error       string `json:"error,omitempty"`
}

// Replay 重发 raw HTTP 请求（调试用）
// - save=false：仅返回请求/响应 raw
// - save=true：把本次调试得到的 URL（含参数）保存进 file_leak_results，历史任务可查
func (h *FileLeakHandler) Replay(c *gin.Context) {
	var req FileLeakReplayRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"code": 400, "message": "参数错误", "error": err.Error()})
		return
	}
	if strings.TrimSpace(req.RequestRaw) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"code": 400, "message": "request_raw 不能为空"})
		return
	}
	if req.TimeoutMS <= 0 {
		req.TimeoutMS = 15000
	}

	replayRes, err := services.ReplayRawHTTPRequest(req.RequestRaw, req.DefaultURL, time.Duration(req.TimeoutMS)*time.Millisecond)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{
			"code":    500,
			"message": "重发失败",
			"error":   err.Error(),
		})
		return
	}

	var saved *models.FileLeakResult
	if req.Save {
		if h.db == nil {
			c.JSON(http.StatusOK, gin.H{"code": 500, "message": "数据库未初始化，无法保存"})
			return
		}
		if req.TaskID == 0 {
			c.JSON(http.StatusOK, gin.H{"code": 400, "message": "task_id 不能为空（用于保存到历史任务）"})
			return
		}

		// 确认任务存在
		var task models.FileLeakScanTask
		if err := h.db.First(&task, req.TaskID).Error; err != nil {
			c.JSON(http.StatusOK, gin.H{"code": 404, "message": "任务不存在"})
			return
		}

		// 去重：同任务同 full_url 不重复保存
		var exist models.FileLeakResult
		if err := h.db.Where("task_id = ? AND full_url = ?", req.TaskID, replayRes.ParsedURL).First(&exist).Error; err == nil {
			saved = &exist
		} else {
			pu, _ := url.Parse(replayRes.ParsedURL)
			filePath := ""
			if pu != nil {
				filePath = pu.Path
				if filePath == "" {
					filePath = "/"
				}
			}

			// 生成参数 JSON（可选）
			inferredParams := ""
			if pu != nil && len(pu.Query()) > 0 {
				type kv struct {
					Name  string `json:"name"`
					Value string `json:"value"`
				}
				arr := make([]kv, 0)
				for k, vs := range pu.Query() {
					for _, v := range vs {
						arr = append(arr, kv{Name: k, Value: v})
					}
				}
				if b, err := json.Marshal(arr); err == nil {
					inferredParams = string(b)
				}
			}

			newRes := &models.FileLeakResult{
				TaskID:         req.TaskID,
				URL:            replayRes.ParsedURL,
				FilePath:       filePath,
				FullURL:        replayRes.ParsedURL,
				Source:         "manual_debug",
				RiskLevel:      "low",
				IsVerified:     replayRes.StatusCode > 0,
				StatusCode:     replayRes.StatusCode,
				ContentType:    replayRes.ContentType,
				ContentSize:    replayRes.ContentSize,
				ContentPreview: "",
				AIComment:      "手动重发包保存",
				InferredParams: inferredParams,
			}
			if err := h.db.Create(newRes).Error; err != nil {
				c.JSON(http.StatusOK, gin.H{"code": 500, "message": "保存失败", "error": err.Error()})
				return
			}
			saved = newRes
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"code":    200,
		"message": "success",
		"data": gin.H{
			"parsed_url":   replayRes.ParsedURL,
			"request_raw":  replayRes.RequestRaw,
			"response_raw": replayRes.ResponseRaw,
			"status_code":  replayRes.StatusCode,
			"duration_ms":  replayRes.DurationMS,
			"truncated":    replayRes.Truncated,
			"content_type": replayRes.ContentType,
			"content_size": replayRes.ContentSize,
			"saved_result": saved,
		},
	})
}

// ReplayFuzz 类 Intruder 的批量重发（不自动保存）
// 规则：
// - request_raw 中用 `§payload§`（或 `§PAYLOAD§`）作为注入点
// - payloads 为字典列表（每个 payload 会替换注入点并发送一次）
// - 返回每条 payload 的请求/响应 raw（可截断）
func (h *FileLeakHandler) ReplayFuzz(c *gin.Context) {
	var req FileLeakReplayFuzzRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"code": 400, "message": "参数错误", "error": err.Error()})
		return
	}
	if strings.TrimSpace(req.RequestRaw) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"code": 400, "message": "request_raw 不能为空"})
		return
	}
	if len(req.Payloads) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"code": 400, "message": "payloads 不能为空"})
		return
	}
	if req.Concurrency <= 0 {
		req.Concurrency = 5
	}
	if req.Concurrency > 30 {
		req.Concurrency = 30
	}
	if req.TimeoutMS <= 0 {
		req.TimeoutMS = 15000
	}
	if req.MaxRawBytes <= 0 {
		req.MaxRawBytes = 32 * 1024 // 32KB/条，避免一次返回过大
	}

	// 注入点检查：支持任意 §xxx§ 标记
	fuzzMarkerRe := regexp.MustCompile(`§[^§]+§`)
	if !fuzzMarkerRe.MatchString(req.RequestRaw) {
		c.JSON(http.StatusOK, gin.H{"code": 400, "message": "request_raw 中未找到注入点，请用 §任意名称§ 标记注入点"})
		return
	}

	type job struct {
		i       int
		payload string
	}
	jobs := make(chan job)
	results := make([]FileLeakReplayFuzzItem, len(req.Payloads))

	worker := func() {
		for j := range jobs {
			// 替换所有 §xxx§ 标记为当前 payload（Sniper 模式：所有注入点用同一个 payload）
			raw := fuzzMarkerRe.ReplaceAllString(req.RequestRaw, j.payload)
			r, err := services.ReplayRawHTTPRequest(raw, req.DefaultURL, time.Duration(req.TimeoutMS)*time.Millisecond)
			if err != nil {
				results[j.i] = FileLeakReplayFuzzItem{
					Payload: j.payload,
					Error:   err.Error(),
				}
				continue
			}
			item := FileLeakReplayFuzzItem{
				Payload:     j.payload,
				ParsedURL:   r.ParsedURL,
				StatusCode:  r.StatusCode,
				DurationMS:  r.DurationMS,
				Truncated:   r.Truncated,
				RequestRaw:  r.RequestRaw,
				ResponseRaw: r.ResponseRaw,
			}

			// 二次截断：限制 raw 总体大小（响应 raw 可能包含 body）
			if len(item.RequestRaw) > req.MaxRawBytes {
				item.RequestRaw = item.RequestRaw[:req.MaxRawBytes] + "\n\n[TRUNCATED]"
			}
			if len(item.ResponseRaw) > req.MaxRawBytes {
				item.ResponseRaw = item.ResponseRaw[:req.MaxRawBytes] + "\n\n[TRUNCATED]"
				item.Truncated = true
			}
			results[j.i] = item
		}
	}

	var wg sync.WaitGroup
	for w := 0; w < req.Concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			worker()
		}()
	}

	for i, p := range req.Payloads {
		p = strings.TrimSpace(p)
		if p == "" {
			results[i] = FileLeakReplayFuzzItem{Payload: "", Error: "payload 为空"}
			continue
		}
		jobs <- job{i: i, payload: p}
	}
	close(jobs)
	wg.Wait()

	c.JSON(http.StatusOK, gin.H{
		"code":    200,
		"message": "success",
		"data": gin.H{
			"count":   len(results),
			"results": results,
		},
	})
}

func (h *FileLeakHandler) ensureFileLeakSchema() error {
	if h.db == nil {
		return fmt.Errorf("database is nil")
	}
	if err := database.AutoMigrate(h.db,
		&models.FileLeakScanTask{},
		&models.FileLeakResult{},
		&models.FileLeakDiscoveredRoute{},
		&models.FileLeakDict{},
		&models.SensitiveInfo{},
	); err != nil {
		return err
	}
	if err := h.ensureFileLeakIndexes(); err != nil {
		return err
	}
	return h.repairFileLeakColumns()
}

func (h *FileLeakHandler) ensureFileLeakIndexes() error {
	if h.db == nil || !h.db.Migrator().HasTable(&models.FileLeakResult{}) {
		return nil
	}
	if err := h.db.Exec("CREATE INDEX IF NOT EXISTS idx_file_leak_results_task_id_id ON file_leak_results(task_id, id)").Error; err != nil {
		return fmt.Errorf("create file leak task/id index: %w", err)
	}
	return nil
}

func (h *FileLeakHandler) repairFileLeakColumns() error {
	if h.db == nil {
		return fmt.Errorf("database is nil")
	}
	m := h.db.Migrator()
	if !m.HasTable(&models.FileLeakScanTask{}) {
		return nil
	}
	taskColumns := []struct {
		name  string
		field string
	}{
		{"final_url", "FinalURL"},
		{"status", "Status"},
		{"task_source", "TaskSource"},
		{"parent_task_id", "ParentTaskID"},
		{"hidden", "Hidden"},
		{"scan_modes", "ScanModes"},
		{"max_depth", "MaxDepth"},
		{"max_workers", "MaxWorkers"},
		{"verify_files", "VerifyFiles"},
		{"total_paths", "TotalPaths"},
		{"verified_paths", "VerifiedPaths"},
		{"progress", "Progress"},
		{"project_id", "ProjectID"},
		{"error_msg", "ErrorMsg"},
		{"discovered_routes", "DiscoveredRoutes"},
	}
	for _, column := range taskColumns {
		if !m.HasColumn(&models.FileLeakScanTask{}, column.name) {
			if err := m.AddColumn(&models.FileLeakScanTask{}, column.field); err != nil {
				return fmt.Errorf("add %s column: %w", column.name, err)
			}
		}
	}
	return nil
}

func (h *FileLeakHandler) deleteFileLeakRouteCandidates(query string, args ...interface{}) {
	if h == nil || h.db == nil {
		return
	}
	if !h.db.Migrator().HasTable(&models.FileLeakDiscoveredRoute{}) {
		fmt.Printf("ℹ️ [文件泄露] 路由候选表尚不存在，跳过附属数据删除\n")
		return
	}
	if err := h.db.Where(query, args...).Delete(&models.FileLeakDiscoveredRoute{}).Error; err != nil {
		// 路由候选是派生情报，不应阻断历史任务删除。记录 warning 后继续删除主任务。
		fmt.Printf("⚠️ [文件泄露] 删除路由候选失败，继续删除任务: %v\n", err)
	}
}

// normalizeCreateScanRequest 统一处理单目标/多目标字段和兼容字段，确保 API 与 Worker 使用同一套默认值。
func normalizeCreateScanRequest(req *CreateScanRequest) ([]string, int, int, int, int, []string, bool) {
	var targetURLs []string
	if len(req.URLs) > 0 {
		targetURLs = req.URLs
	} else if req.TargetURL != "" {
		targetURLs = []string{req.TargetURL}
	} else if req.URL != "" {
		targetURLs = []string{req.URL}
	}

	cleanedTargets := make([]string, 0, len(targetURLs))
	seenTargets := make(map[string]struct{}, len(targetURLs))
	for _, target := range targetURLs {
		target = strings.TrimSpace(target)
		if target == "" {
			continue
		}
		if _, exists := seenTargets[target]; exists {
			continue
		}
		seenTargets[target] = struct{}{}
		cleanedTargets = append(cleanedTargets, target)
	}

	if req.MaxDepth == 0 {
		req.MaxDepth = 3
	}
	if req.MaxDepth < 1 {
		req.MaxDepth = 1
	}
	if req.MaxDepth > maxFileLeakMaxDepth {
		req.MaxDepth = maxFileLeakMaxDepth
	}
	concurrency := req.Concurrency
	if concurrency == 0 {
		concurrency = req.Threads
	}
	if concurrency == 0 {
		concurrency = req.MaxWorkers
	}
	if concurrency == 0 {
		concurrency = 200
	}
	if concurrency < 1 {
		concurrency = 1
	}
	if concurrency > maxFileLeakModeConcurrency {
		concurrency = maxFileLeakModeConcurrency
	}

	globalConcurrency := req.GlobalConcurrency
	if globalConcurrency == 0 {
		globalConcurrency = 80
	}
	if globalConcurrency < 1 {
		globalConcurrency = 1
	}
	if globalConcurrency > maxFileLeakGlobalConcurrency {
		globalConcurrency = maxFileLeakGlobalConcurrency
	}

	targetTimeout := req.TargetTimeout
	if targetTimeout == 0 {
		targetTimeout = 600
	}
	if targetTimeout < 1 {
		targetTimeout = 1
	}
	if targetTimeout > maxFileLeakTargetTimeout {
		targetTimeout = maxFileLeakTargetTimeout
	}

	requestTimeout := req.RequestTimeout
	if requestTimeout == 0 {
		requestTimeout = req.Timeout
	}
	if requestTimeout == 0 {
		requestTimeout = 8
	}
	if requestTimeout < 1 {
		requestTimeout = 1
	}
	if requestTimeout > maxFileLeakRequestTimeout {
		requestTimeout = maxFileLeakRequestTimeout
	}

	if len(req.ScanModes) == 0 {
		req.ScanModes = []string{"wayback", "crawler", "smart_dict", "backup"}
	}

	enableAIFilter := true
	if req.EnableAIFilter != nil {
		enableAIFilter = *req.EnableAIFilter
	}

	return cleanedTargets, concurrency, globalConcurrency, targetTimeout, requestTimeout, services.NormalizeExtensionsList(req.ExcludeExtensions), enableAIFilter
}

func currentProxySnapshot() *taskqueue.ProxyConfigSnapshot {
	cfg := utils.LoadProxyConfig()
	if cfg == nil {
		return nil
	}
	return &taskqueue.ProxyConfigSnapshot{
		Configured: cfg.Configured,
		Enabled:    cfg.Enabled,
		HTTPProxy:  cfg.HTTPProxy,
		HTTPSProxy: cfg.HTTPSProxy,
	}
}

func defaultFileLeakScanModesFromTask(task models.FileLeakScanTask) []string {
	var scanModes []string
	if strings.TrimSpace(task.ScanModes) != "" {
		_ = json.Unmarshal([]byte(task.ScanModes), &scanModes)
	}
	if len(scanModes) == 0 {
		scanModes = []string{"wayback", "crawler", "smart_dict", "backup"}
	}
	return scanModes
}

func normalizeRecoveredFileLeakPayload(payload *taskqueue.FileLeakScanPayload, task models.FileLeakScanTask) {
	if payload.TaskID == 0 {
		payload.TaskID = task.ID
	}

	cleanedTargets := make([]string, 0, len(payload.TargetURLs)+1)
	seenTargets := make(map[string]struct{}, len(payload.TargetURLs)+1)
	for _, target := range payload.TargetURLs {
		target = strings.TrimSpace(target)
		if target == "" {
			continue
		}
		if _, exists := seenTargets[target]; exists {
			continue
		}
		seenTargets[target] = struct{}{}
		cleanedTargets = append(cleanedTargets, target)
	}
	if len(cleanedTargets) == 0 && strings.TrimSpace(task.TargetURL) != "" {
		cleanedTargets = append(cleanedTargets, strings.TrimSpace(task.TargetURL))
	}
	payload.TargetURLs = cleanedTargets

	if len(payload.ScanModes) == 0 {
		payload.ScanModes = defaultFileLeakScanModesFromTask(task)
	}

	if payload.MaxDepth <= 0 {
		payload.MaxDepth = task.MaxDepth
	}
	if payload.MaxDepth <= 0 {
		payload.MaxDepth = 3
	}
	if payload.MaxDepth > maxFileLeakMaxDepth {
		payload.MaxDepth = maxFileLeakMaxDepth
	}

	if payload.Concurrency <= 0 {
		payload.Concurrency = task.MaxWorkers
	}
	if payload.Concurrency <= 0 {
		payload.Concurrency = 200
	}
	if payload.Concurrency > maxFileLeakModeConcurrency {
		payload.Concurrency = maxFileLeakModeConcurrency
	}

	if payload.GlobalConcurrency <= 0 {
		payload.GlobalConcurrency = 80
	}
	if payload.GlobalConcurrency > maxFileLeakGlobalConcurrency {
		payload.GlobalConcurrency = maxFileLeakGlobalConcurrency
	}

	if payload.TargetTimeout <= 0 {
		payload.TargetTimeout = 600
	}
	if payload.TargetTimeout > maxFileLeakTargetTimeout {
		payload.TargetTimeout = maxFileLeakTargetTimeout
	}

	if payload.RequestTimeout <= 0 {
		payload.RequestTimeout = 8
	}
	if payload.RequestTimeout > maxFileLeakRequestTimeout {
		payload.RequestTimeout = maxFileLeakRequestTimeout
	}

	if payload.ProxyConfig == nil {
		payload.ProxyConfig = currentProxySnapshot()
	}
}

func buildFileLeakScanPayloadFromTask(task models.FileLeakScanTask) taskqueue.FileLeakScanPayload {
	payload := taskqueue.FileLeakScanPayload{
		TaskID:         task.ID,
		TargetURLs:     []string{task.TargetURL},
		ScanModes:      defaultFileLeakScanModesFromTask(task),
		MaxDepth:       task.MaxDepth,
		Concurrency:    task.MaxWorkers,
		VerifyFiles:    task.VerifyFiles,
		EnableAIFilter: true,
		ProxyConfig:    currentProxySnapshot(),
	}
	normalizeRecoveredFileLeakPayload(&payload, task)
	return payload
}

func buildFileLeakScanPayloadForRecovery(task models.FileLeakScanTask, snapshot []byte) taskqueue.FileLeakScanPayload {
	if len(snapshot) > 0 {
		var payload taskqueue.FileLeakScanPayload
		if err := json.Unmarshal(snapshot, &payload); err == nil {
			normalizeRecoveredFileLeakPayload(&payload, task)
			return payload
		}
	}
	return buildFileLeakScanPayloadFromTask(task)
}

func parseFileLeakRecoveryCount(meta map[string]string) int {
	if meta == nil {
		return 0
	}
	for _, key := range []string{"worker_recovery_count", "recovery_count"} {
		if value, err := strconv.Atoi(strings.TrimSpace(meta[key])); err == nil && value > 0 {
			return value
		}
	}
	return 0
}

func fileLeakRecoveryMessage(count int, reason string) string {
	return fmt.Sprintf("Worker 心跳中断，已自动恢复并重新入队（第 %d/%d 次）。原始原因：%s", count, fileLeakWorkerMaxRecoveries, reason)
}

// CreateScan 创建文件泄露扫描任务（通过 Redis/asynq 交给 yokan-worker 执行）
func (h *FileLeakHandler) CreateScan(c *gin.Context) {
	var req CreateScanRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"code":    400,
			"message": "参数错误",
			"error":   err.Error(),
		})
		return
	}

	targetURLs, concurrency, globalConcurrency, targetTimeout, requestTimeout, excludeExtensions, enableAIFilter := normalizeCreateScanRequest(&req)
	if len(targetURLs) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"code": 400, "message": "请提供至少一个目标URL"})
		return
	}

	// 自定义字典仍在 API 层立即写入共享 data/fileleak_custom.txt；worker 镜像会读取 data 目录内字典。
	if len(req.CustomDict) > 0 {
		category := req.DictCategory
		if category == "" {
			category = "custom"
		}
		if err := h.scanner.AddCustomPathsToDict(req.CustomDict, category); err != nil {
			fmt.Printf("添加自定义字典失败: %v\n", err)
		}
	}

	taskName := strings.TrimSpace(req.TaskName)
	if taskName == "" {
		taskName = fmt.Sprintf("文件泄露扫描_%s", time.Now().Format("20060102_150405"))
	}

	scanModesJSON, _ := json.Marshal(req.ScanModes)
	task := models.FileLeakScanTask{
		TaskName:    taskName,
		TargetURL:   targetURLs[0],
		Status:      "pending",
		TaskSource:  "standalone",
		Hidden:      false,
		ProjectID:   req.ProjectID,
		ScanModes:   string(scanModesJSON),
		MaxDepth:    req.MaxDepth,
		MaxWorkers:  concurrency,
		VerifyFiles: req.VerifyFiles,
		TotalPaths:  0,
		Progress:    0,
		ErrorMsg:    "",
	}

	if err := h.db.Create(&task).Error; err != nil {
		firstErr := err
		fmt.Printf("⚠️ [文件泄露] 创建任务失败，尝试补偿迁移后重试: %v\n", firstErr)
		if migrateErr := h.ensureFileLeakSchema(); migrateErr == nil {
			err = h.db.Create(&task).Error
		} else {
			err = fmt.Errorf("%v; auto migrate failed: %w", firstErr, migrateErr)
		}
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{
				"code":    500,
				"message": "创建任务失败",
				"error":   err.Error(),
			})
			return
		}
	}

	progressKey := strconv.FormatUint(uint64(task.ID), 10)
	taskqueue.ResetTaskRuntime(progressKey)
	taskqueue.SetTaskStatus(progressKey, taskqueue.TypeFileLeakScan, "pending", 0, "等待 Worker 执行")
	taskqueue.AppendTaskEvent(progressKey, "log", "info", "queue", fmt.Sprintf("任务已创建，等待 Worker 执行：目标 %d 个", len(targetURLs)), map[string]interface{}{
		"task_type":          taskqueue.TypeFileLeakScan,
		"total_targets":      len(targetURLs),
		"global_concurrency": globalConcurrency,
		"mode_concurrency":   concurrency,
	})
	taskqueue.SetTaskMetrics(progressKey, map[string]interface{}{
		"status":             "pending",
		"progress":           0,
		"total_targets":      len(targetURLs),
		"completed_targets":  0,
		"global_concurrency": globalConcurrency,
		"mode_concurrency":   concurrency,
	})

	payloadStruct := taskqueue.FileLeakScanPayload{
		TaskID:             task.ID,
		TargetURLs:         targetURLs,
		ScanModes:          req.ScanModes,
		MaxDepth:           req.MaxDepth,
		Concurrency:        concurrency,
		GlobalConcurrency:  globalConcurrency,
		TargetTimeout:      targetTimeout,
		RequestTimeout:     requestTimeout,
		VerifyFiles:        req.VerifyFiles,
		CustomDict:         req.CustomDict,
		DictCategory:       req.DictCategory,
		ExcludeExtensions:  excludeExtensions,
		ExcludeStatusCodes: req.ExcludeStatusCodes,
		EnableAIFilter:     enableAIFilter,
		CustomHeaders:      req.CustomHeaders,
		BaseApiPath:        req.BaseApiPath,
		ProxyConfig:        currentProxySnapshot(),
	}
	payload, _ := json.Marshal(payloadStruct)
	taskqueue.SetTaskPayloadSnapshot(progressKey, taskqueue.TypeFileLeakScan, payload)

	if h.taskClient == nil {
		msg := "任务队列未初始化，无法提交文件泄露扫描"
		_ = h.db.Model(&models.FileLeakScanTask{}).Where("id = ?", task.ID).Updates(map[string]interface{}{
			"status":    "failed",
			"error_msg": msg,
		})
		taskqueue.SetTaskStatus(progressKey, taskqueue.TypeFileLeakScan, "failed", 0, msg)
		taskqueue.SetTaskMetrics(progressKey, map[string]interface{}{"status": "failed", "message": msg})
		c.JSON(http.StatusInternalServerError, gin.H{"code": 500, "message": msg})
		return
	}

	if _, err := h.taskClient.EnqueueTask(taskqueue.TypeFileLeakScan, payload,
		asynq.MaxRetry(2),
		asynq.Timeout(time.Duration(targetTimeout*len(targetURLs)+600)*time.Second),
		asynq.Queue("critical"),
	); err != nil {
		errMsg := fmt.Sprintf("文件泄露扫描任务入队失败: %v", err)
		_ = h.db.Model(&models.FileLeakScanTask{}).Where("id = ?", task.ID).Updates(map[string]interface{}{
			"status":    "failed",
			"error_msg": errMsg,
		})
		taskqueue.SetTaskStatus(progressKey, taskqueue.TypeFileLeakScan, "failed", 0, errMsg)
		taskqueue.SetTaskMetrics(progressKey, map[string]interface{}{"status": "failed", "message": errMsg})
		c.JSON(http.StatusInternalServerError, gin.H{
			"code":    500,
			"message": "任务入队失败",
			"error":   err.Error(),
		})
		return
	}

	fmt.Printf("🚀 [文件泄露] 任务已入队 ID=%d，目标数=%d，全局并发=%d，模式并发=%d\n",
		task.ID, len(targetURLs), globalConcurrency, concurrency)
	taskqueue.AppendTaskEvent(progressKey, "log", "info", "queue", "任务已入 Redis/asynq 队列", map[string]interface{}{
		"task_type": taskqueue.TypeFileLeakScan,
	})

	c.JSON(http.StatusOK, gin.H{
		"code":    200,
		"message": "扫描任务已提交到 Worker",
		"data": gin.H{
			"task_id": task.ID,
			"status":  "pending",
		},
	})
}

func (h *FileLeakHandler) countFileLeakResults(taskID uint) int64 {
	if h.db == nil || taskID == 0 {
		return 0
	}
	var count int64
	if err := h.db.Model(&models.FileLeakResult{}).Where("task_id = ?", taskID).Count(&count).Error; err != nil {
		fmt.Printf("⚠️ [文件泄露] 统计任务 %d 实际结果数失败: %v\n", taskID, err)
		return 0
	}
	return count
}

func (h *FileLeakHandler) syncFileLeakTaskResultCount(taskID uint) int64 {
	count := h.countFileLeakResults(taskID)
	if h.db != nil && taskID > 0 {
		if err := h.db.Model(&models.FileLeakScanTask{}).Where("id = ?", taskID).Update("verified_paths", count).Error; err != nil {
			fmt.Printf("⚠️ [文件泄露] 同步任务 %d 实际结果数失败: %v\n", taskID, err)
		}
	}
	return count
}

func isActiveFileLeakTaskStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "pending", "running", "stopping":
		return true
	default:
		return false
	}
}

func parseFileLeakRuntimeUnixMilli(meta map[string]string, key string) (time.Time, bool) {
	raw := strings.TrimSpace(meta[key])
	if raw == "" {
		return time.Time{}, false
	}
	value, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || value <= 0 {
		return time.Time{}, false
	}
	if value < 100000000000 {
		return time.Unix(value, 0), true
	}
	return time.UnixMilli(value), true
}

func fileLeakRuntimeStallReason(task models.FileLeakScanTask, meta map[string]string, now time.Time) (string, bool) {
	if !isActiveFileLeakTaskStatus(task.Status) {
		return "", false
	}
	lastHeartbeat, ok := parseFileLeakRuntimeUnixMilli(meta, "last_heartbeat_at")
	if !ok {
		return "", false
	}
	if recoveryAt, recoveryOK := parseFileLeakRuntimeUnixMilli(meta, "worker_recovery_at"); recoveryOK && recoveryAt.After(lastHeartbeat) && now.Sub(recoveryAt) < fileLeakWorkerHeartbeatStale {
		return "", false
	}
	staleFor := now.Sub(lastHeartbeat)
	if staleFor < fileLeakWorkerHeartbeatStale {
		return "", false
	}
	lastMessage := strings.TrimSpace(meta["last_heartbeat_msg"])
	if lastMessage == "" {
		lastMessage = strings.TrimSpace(meta["last_event_message"])
	}
	if lastMessage == "" {
		lastMessage = "Worker 心跳中断"
	}
	return fmt.Sprintf(
		"Worker 心跳已中断 %s（最后心跳：%s，%s）；任务可能因 worker 重启或 asynq 租约过期退出",
		staleFor.Round(time.Second),
		lastHeartbeat.Format("2006-01-02 15:04:05"),
		lastMessage,
	), true
}

func (h *FileLeakHandler) reconcileFileLeakTaskRuntime(task *models.FileLeakScanTask) bool {
	if h == nil || h.db == nil || task == nil || task.ID == 0 || !isActiveFileLeakTaskStatus(task.Status) {
		return false
	}
	taskID := strconv.FormatUint(uint64(task.ID), 10)
	meta, err := taskqueue.GetTaskMeta(taskID)
	if err != nil || len(meta) == 0 {
		return false
	}
	reason, stalled := fileLeakRuntimeStallReason(*task, meta, time.Now())
	if !stalled {
		return false
	}
	actualCount := h.countFileLeakResults(task.ID)
	if h.tryRecoverFileLeakWorkerTask(task, meta, reason, actualCount) {
		return true
	}
	reason = fmt.Sprintf("%s；自动恢复不可用或已超过 %d 次恢复上限，已自动标记失败，请重新启动扫描", reason, fileLeakWorkerMaxRecoveries)
	progress := task.Progress
	if progress < 0 {
		progress = 0
	}
	if progress > 100 {
		progress = 100
	}
	updates := map[string]interface{}{
		"status":         "failed",
		"error_msg":      reason,
		"verified_paths": actualCount,
	}
	if err := h.db.Model(&models.FileLeakScanTask{}).Where("id = ? AND status IN ?", task.ID, []string{"pending", "running", "stopping"}).Updates(updates).Error; err != nil {
		fmt.Printf("⚠️ [文件泄露] 回收失联任务失败: task=%d err=%v\n", task.ID, err)
		return false
	}
	task.Status = "failed"
	task.ErrorMsg = reason
	task.VerifiedPaths = int(actualCount)

	taskqueue.SetTaskStatus(taskID, taskqueue.TypeFileLeakScan, "failed", float64(progress), reason)
	taskqueue.SetTaskMetrics(taskID, map[string]interface{}{
		"status":          "failed",
		"progress":        progress,
		"total_found":     actualCount,
		"worker_stalled":  true,
		"stall_reason":    reason,
		"reconciled_at":   time.Now().UnixMilli(),
		"last_runtime_at": meta["last_heartbeat_at"],
	})
	taskqueue.AppendTaskEvent(taskID, "log", "error", "worker", reason, map[string]interface{}{
		"task_type":       taskqueue.TypeFileLeakScan,
		"total_found":     actualCount,
		"worker_stalled":  true,
		"last_runtime_at": meta["last_heartbeat_at"],
	})
	return true
}

func (h *FileLeakHandler) tryRecoverFileLeakWorkerTask(task *models.FileLeakScanTask, meta map[string]string, reason string, actualCount int64) bool {
	if h == nil || h.db == nil || task == nil || task.ID == 0 || h.taskClient == nil {
		return false
	}
	if strings.TrimSpace(task.TargetURL) == "" {
		return false
	}
	// Attack-chain child tasks are synchronously awaited by the parent execution. Requeueing
	// them after the parent context is gone can create orphaned results, so only standalone
	// /misc-tools/file-leak tasks are auto-recovered here.
	if strings.TrimSpace(task.TaskSource) != "" && !strings.EqualFold(strings.TrimSpace(task.TaskSource), "standalone") {
		return false
	}
	recoveryCount := parseFileLeakRecoveryCount(meta)
	if recoveryCount >= fileLeakWorkerMaxRecoveries {
		return false
	}
	nextRecoveryCount := recoveryCount + 1
	taskID := strconv.FormatUint(uint64(task.ID), 10)
	lockID := "file_leak_recover:" + taskID
	lockAcquired, lockValue, err := taskqueue.TryAcquireExecutionLock(lockID, fileLeakWorkerHeartbeatStale)
	if err != nil {
		fmt.Printf("⚠️ [文件泄露] 自动恢复获取锁失败: task=%d err=%v\n", task.ID, err)
		return false
	}
	if !lockAcquired {
		// 另一个 /status 或 /runtime 轮询请求已经触发恢复。这里返回 true，
		// 避免并发请求把同一个失联任务误标失败或重复入队。
		return true
	}
	recovered := false
	defer func() {
		if !recovered {
			taskqueue.ReleaseExecutionLock(lockID, lockValue)
		}
	}()

	var snapshot []byte
	if raw, err := taskqueue.GetTaskPayloadSnapshot(taskID, taskqueue.TypeFileLeakScan); err == nil {
		snapshot = raw
	}
	payload := buildFileLeakScanPayloadForRecovery(*task, snapshot)
	payloadJSON, _ := json.Marshal(payload)
	timeoutSeconds := payload.TargetTimeout*len(payload.TargetURLs) + 600
	if timeoutSeconds < 600 {
		timeoutSeconds = 600
	}
	if _, err := h.taskClient.EnqueueTask(taskqueue.TypeFileLeakScan, payloadJSON,
		asynq.MaxRetry(2),
		asynq.Timeout(time.Duration(timeoutSeconds)*time.Second),
		asynq.Queue("critical"),
	); err != nil {
		fmt.Printf("⚠️ [文件泄露] 自动恢复入队失败: task=%d err=%v\n", task.ID, err)
		return false
	}

	message := fileLeakRecoveryMessage(nextRecoveryCount, reason)
	updates := map[string]interface{}{
		"status":         "pending",
		"progress":       task.Progress,
		"verified_paths": actualCount,
		"error_msg":      "",
	}
	if err := h.db.Model(&models.FileLeakScanTask{}).
		Where("id = ? AND status IN ?", task.ID, []string{"pending", "running", "stopping"}).
		Updates(updates).Error; err != nil {
		fmt.Printf("⚠️ [文件泄露] 自动恢复更新任务失败: task=%d err=%v\n", task.ID, err)
		return false
	}

	task.Status = "pending"
	task.ErrorMsg = ""
	task.VerifiedPaths = int(actualCount)

	taskqueue.SetTaskStatus(taskID, taskqueue.TypeFileLeakScan, "pending", float64(task.Progress), message)
	taskqueue.SetTaskMetrics(taskID, map[string]interface{}{
		"status":                "pending",
		"progress":              task.Progress,
		"total_found":           actualCount,
		"worker_recovering":     true,
		"worker_recovery_count": nextRecoveryCount,
		"worker_recovery_at":    time.Now().UnixMilli(),
		"worker_stall_reason":   reason,
		"last_runtime_at":       meta["last_heartbeat_at"],
	})
	taskqueue.AppendTaskEvent(taskID, "log", "warn", "worker", message, map[string]interface{}{
		"task_type":             taskqueue.TypeFileLeakScan,
		"total_found":           actualCount,
		"worker_recovering":     true,
		"worker_recovery_count": nextRecoveryCount,
		"last_runtime_at":       meta["last_heartbeat_at"],
	})
	recovered = true
	return true
}

// GetTaskList 获取任务列表
func (h *FileLeakHandler) GetTaskList(c *gin.Context) {
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "10"))
	projectID := c.Query("project_id")
	includeHidden := strings.EqualFold(c.Query("include_hidden"), "true") || c.Query("include_hidden") == "1"

	query := h.db.Model(&models.FileLeakScanTask{})
	if !includeHidden {
		query = query.Where("hidden = ? OR hidden IS NULL", false)
	}
	if projectID != "" {
		query = query.Where("project_id = ?", projectID)
	}

	var total int64
	query.Count(&total)

	var tasks []models.FileLeakScanTask
	offset := (page - 1) * pageSize
	if err := query.Order("created_at DESC").Offset(offset).Limit(pageSize).Find(&tasks).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "查询失败"})
		return
	}
	for i := range tasks {
		h.reconcileFileLeakTaskRuntime(&tasks[i])
		tasks[i].VerifiedPaths = int(h.countFileLeakResults(tasks[i].ID))
	}

	c.JSON(http.StatusOK, gin.H{
		"code":    200,
		"message": "success",
		"data": gin.H{
			"tasks":     tasks,
			"total":     total,
			"page":      page,
			"page_size": pageSize,
		},
	})
}

// GetTaskDetail 获取任务详情
func (h *FileLeakHandler) GetTaskDetail(c *gin.Context) {
	taskID := c.Param("id")

	var task models.FileLeakScanTask
	if err := h.db.First(&task, taskID).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			c.JSON(http.StatusNotFound, gin.H{"error": "任务不存在"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	task.VerifiedPaths = int(h.countFileLeakResults(task.ID))
	h.reconcileFileLeakTaskRuntime(&task)
	c.JSON(http.StatusOK, gin.H{
		"code":    200,
		"message": "success",
		"data": gin.H{
			"task": task,
		},
	})
}

// GetTaskResults 获取任务的文件泄露结果（支持增量拉取）
func (h *FileLeakHandler) GetTaskResults(c *gin.Context) {
	taskID := c.Param("id")
	if taskID == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"code":    400,
			"message": "任务ID不能为空",
		})
		return
	}

	// 验证任务是否存在
	var task models.FileLeakScanTask
	if err := h.db.First(&task, taskID).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			c.JSON(http.StatusNotFound, gin.H{
				"code":    404,
				"message": "任务不存在",
			})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{
			"code":    500,
			"message": "查询任务失败",
			"error":   err.Error(),
		})
		return
	}
	h.reconcileFileLeakTaskRuntime(&task)

	// 获取查询参数。优先使用 after_id 游标，避免大量结果在同一毫秒落库时
	// 仅靠 created_at > since 丢页；since 保留为旧前端兼容兜底。
	limit, _ := strconv.Atoi(c.DefaultQuery("limit", "200"))
	if limit <= 0 {
		limit = 200
	}
	if limit > 1000 {
		limit = 1000
	}
	sinceStr := c.Query("since") // 兼容旧版：时间戳（毫秒）
	afterIDStr := c.Query("after_id")
	if afterIDStr == "" {
		afterIDStr = c.Query("cursor")
	}
	var afterID uint64
	if afterIDStr != "" {
		if parsed, err := strconv.ParseUint(afterIDStr, 10, 64); err == nil {
			afterID = parsed
		}
	}

	includeDeleted := strings.EqualFold(c.Query("include_deleted"), "true") || c.Query("include_deleted") == "1"
	queryDB := h.db.Model(&models.FileLeakResult{})
	if includeDeleted {
		queryDB = h.db.Unscoped().Model(&models.FileLeakResult{})
	}
	query := queryDB.Where("task_id = ?", taskID).Order("id ASC")

	// 增量查询：优先 ID 游标，其次时间戳兜底。
	if afterID > 0 {
		query = query.Where("id > ?", afterID)
	} else if sinceStr != "" {
		sinceTimestamp, err := strconv.ParseInt(sinceStr, 10, 64)
		if err == nil && sinceTimestamp > 0 {
			sinceTime := time.UnixMilli(sinceTimestamp)
			query = query.Where("created_at > ?", sinceTime)
		}
	}

	query = query.Limit(limit + 1)

	var results []models.FileLeakResult
	if err := query.Find(&results).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"code":    500,
			"message": "查询失败",
			"error":   err.Error(),
		})
		return
	}

	hasMore := len(results) > limit
	if hasMore {
		results = results[:limit]
	}

	// 计算下一次查询的 since / after_id 值
	var nextSince int64
	nextID := afterID
	if len(results) > 0 {
		lastResult := results[len(results)-1]
		nextSince = lastResult.CreatedAt.UnixMilli()
		nextID = uint64(lastResult.ID)
	} else if sinceStr != "" {
		// 如果没有新结果，返回当前的 since 值
		nextSince, _ = strconv.ParseInt(sinceStr, 10, 64)
	} else {
		nextSince = time.Now().UnixMilli()
	}

	c.JSON(http.StatusOK, gin.H{
		"code":    200,
		"message": "success",
		"data": gin.H{
			"results":     results,
			"count":       len(results),
			"total_count": h.syncFileLeakTaskResultCount(task.ID),
			"next_since":  nextSince,
			"next_id":     nextID,
			"has_more":    hasMore,
			"task_status": task.Status,
		},
	})
}

// StopScan 停止正在执行的扫描任务
func (h *FileLeakHandler) StopScan(c *gin.Context) {
	taskID := c.Param("id")
	if taskID == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"code":    400,
			"message": "任务ID不能为空",
		})
		return
	}

	tid, err := strconv.ParseUint(taskID, 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"code":    400,
			"message": "无效的任务ID",
		})
		return
	}

	var task models.FileLeakScanTask
	if err := h.db.First(&task, taskID).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{
			"code":    404,
			"message": "任务不存在",
		})
		return
	}

	if task.Status == "completed" || task.Status == "failed" || task.Status == "stopped" || task.Status == "cancelled" || task.Status == "canceled" {
		c.JSON(http.StatusOK, gin.H{
			"code":    200,
			"message": fmt.Sprintf("任务已处于 %s 状态", task.Status),
			"data":    gin.H{"task_id": task.ID, "status": task.Status},
		})
		return
	}

	// 分布式停止：先写 DB 的中间态，worker 会在目标间和请求 context 中轮询到停止请求。
	// 不直接写 stopped，避免前端把 stopped 当终态后停止轮询，漏掉 worker 收尾 flush 的最后一批结果。
	if err := h.db.Model(&models.FileLeakScanTask{}).Where("id = ?", tid).Updates(map[string]interface{}{
		"status":    "stopping",
		"error_msg": "用户请求停止",
	}).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"code":    500,
			"message": "停止任务失败",
			"error":   err.Error(),
		})
		return
	}
	taskqueue.SetTaskStatus(taskID, taskqueue.TypeFileLeakScan, "stopping", float64(task.Progress), "用户请求停止，正在收尾保存结果")
	taskqueue.SetTaskMetrics(taskID, map[string]interface{}{"status": "stopping", "progress": task.Progress, "message": "用户请求停止，正在收尾保存结果"})
	taskqueue.AppendTaskEvent(taskID, "log", "warn", "stopping", "用户请求停止，任务已标记为 stopping，等待 Worker 收尾", map[string]interface{}{
		"task_type": taskqueue.TypeFileLeakScan,
	})

	// 兼容旧的 backend-local goroutine：如果本进程内有 cancel 函数，也立即触发。
	h.cancelMu.RLock()
	cancelFn, exists := h.cancels[uint(tid)]
	h.cancelMu.RUnlock()
	if exists {
		cancelFn()
	}
	fmt.Printf("⏹️ [文件泄露] 用户请求停止任务 ID=%d（DB stopped，local_cancel=%v）\n", tid, exists)

	c.JSON(http.StatusOK, gin.H{
		"code":    200,
		"message": "已发送停止信号",
		"data": gin.H{
			"task_id": uint(tid),
			"status":  "stopping",
		},
	})
}

func (h *FileLeakHandler) DeleteTask(c *gin.Context) {
	taskID := c.Param("id")
	if taskID == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"code":    400,
			"message": "任务ID不能为空",
		})
		return
	}

	if err := h.db.Model(&models.FileLeakScanTask{}).Where("id = ?", taskID).Updates(map[string]interface{}{
		"status":    "stopping",
		"error_msg": "用户删除任务",
	}).Error; err != nil {
		fmt.Printf("⚠️ [文件泄露] 删除前标记停止失败: task=%s err=%v\n", taskID, err)
	}
	taskqueue.SetTaskStatus(taskID, taskqueue.TypeFileLeakScan, "stopping", 0, "用户删除任务")

	// 先删除关联的结果
	if err := h.db.Where("task_id = ?", taskID).Delete(&models.FileLeakResult{}).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"code":    500,
			"message": "删除结果失败",
			"error":   err.Error(),
		})
		return
	}

	h.deleteFileLeakRouteCandidates("task_id = ?", taskID)

	// 再删除任务
	if err := h.db.Delete(&models.FileLeakScanTask{}, taskID).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"code":    500,
			"message": "删除任务失败",
			"error":   err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"code":    200,
		"message": "删除成功",
	})
}

// DeleteTasks 批量删除任务
func (h *FileLeakHandler) DeleteTasks(c *gin.Context) {
	var req struct {
		TaskIDs []uint `json:"task_ids"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"code":    400,
			"message": "参数错误",
			"error":   err.Error(),
		})
		return
	}

	if len(req.TaskIDs) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{
			"code":    400,
			"message": "请选择要删除的任务",
		})
		return
	}

	if err := h.db.Model(&models.FileLeakScanTask{}).Where("id IN ?", req.TaskIDs).Updates(map[string]interface{}{
		"status":    "stopping",
		"error_msg": "用户批量删除任务",
	}).Error; err != nil {
		fmt.Printf("⚠️ [文件泄露] 批量删除前标记停止失败: tasks=%v err=%v\n", req.TaskIDs, err)
	}
	for _, tid := range req.TaskIDs {
		taskqueue.SetTaskStatus(strconv.FormatUint(uint64(tid), 10), taskqueue.TypeFileLeakScan, "stopping", 0, "用户批量删除任务")
	}

	// 先删除关联的结果
	if err := h.db.Where("task_id IN ?", req.TaskIDs).Delete(&models.FileLeakResult{}).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"code":    500,
			"message": "删除结果失败",
			"error":   err.Error(),
		})
		return
	}

	h.deleteFileLeakRouteCandidates("task_id IN ?", req.TaskIDs)

	// 再删除任务
	if err := h.db.Where("id IN ?", req.TaskIDs).Delete(&models.FileLeakScanTask{}).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"code":    500,
			"message": "删除任务失败",
			"error":   err.Error(),
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"code":    200,
		"message": fmt.Sprintf("成功删除 %d 个任务", len(req.TaskIDs)),
	})
}

func (h *FileLeakHandler) DownloadFile(c *gin.Context) {
	c.JSON(http.StatusNotImplemented, gin.H{
		"code":    501,
		"message": "暂未实现",
	})
}

func (h *FileLeakHandler) GetStatistics(c *gin.Context) {
	c.JSON(http.StatusNotImplemented, gin.H{
		"code":    501,
		"message": "暂未实现",
	})
}

// GetDiscoveredRoutes 获取任务发现的所有路由/端点（不受状态码过滤影响）
func (h *FileLeakHandler) GetDiscoveredRoutes(c *gin.Context) {
	taskID := c.Param("id")
	if taskID == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"code":    400,
			"message": "任务ID不能为空",
		})
		return
	}

	// 查询任务
	var task models.FileLeakScanTask
	if err := h.db.First(&task, taskID).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			c.JSON(http.StatusNotFound, gin.H{
				"code":    404,
				"message": "任务不存在",
			})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{
			"code":    500,
			"message": "查询任务失败",
			"error":   err.Error(),
		})
		return
	}

	var dbRoutes []models.FileLeakDiscoveredRoute
	if err := h.db.
		Where("task_id = ?", task.ID).
		Order("created_at ASC, id ASC").
		Find(&dbRoutes).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"code":    500,
			"message": "查询路由数据失败",
			"error":   err.Error(),
		})
		return
	}

	routes := make([]map[string]string, 0, len(dbRoutes))
	for _, route := range dbRoutes {
		routes = append(routes, map[string]string{
			"path":          route.Path,
			"source":        route.Source,
			"source_url":    route.SourceURL,
			"evidence_type": route.EvidenceType,
			"context":       route.Context,
		})
	}

	// 兼容旧任务：新表没有数据时再读历史 JSON 快照。
	if len(routes) == 0 && task.DiscoveredRoutes != "" {
		if err := json.Unmarshal([]byte(task.DiscoveredRoutes), &routes); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{
				"code":    500,
				"message": "解析路由数据失败",
				"error":   err.Error(),
			})
			return
		}
	}

	// 清理 path 字段：去掉首尾引号，确保以 / 开头
	for i, r := range routes {
		if p, ok := r["path"]; ok {
			// 去掉首尾引号
			p = strings.Trim(p, `"'`)
			// 确保以 / 开头
			if p != "" && !strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "http://") && !strings.HasPrefix(p, "https://") && !strings.HasPrefix(p, "//") {
				p = "/" + p
			}
			routes[i]["path"] = p
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"code":    200,
		"message": "success",
		"data": gin.H{
			"task_id":    task.ID,
			"target_url": task.TargetURL,
			"routes":     routes,
			"count":      len(routes),
		},
	})
}

// AIFuzzRequest AI Fuzz请求
type AIFuzzRequest struct {
	Routes []string `json:"routes"`  // 要fuzz的路由列表
	TaskID uint     `json:"task_id"` // 可选：从任务获取路由
}

// AIFuzzGenerate 🔥 AI智能生成Fuzz路径
func (h *FileLeakHandler) AIFuzzGenerate(c *gin.Context) {
	var req AIFuzzRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"code":    400,
			"message": "参数错误",
			"error":   err.Error(),
		})
		return
	}

	var routes []string

	// 如果提供了TaskID，从任务获取路由
	if req.TaskID > 0 {
		var task models.FileLeakScanTask
		if err := h.db.First(&task, req.TaskID).Error; err != nil {
			c.JSON(http.StatusNotFound, gin.H{
				"code":    404,
				"message": "任务不存在",
			})
			return
		}

		// 解析路由
		if task.DiscoveredRoutes != "" {
			var routeData []map[string]string
			if err := json.Unmarshal([]byte(task.DiscoveredRoutes), &routeData); err == nil {
				for _, r := range routeData {
					if path, ok := r["path"]; ok {
						routes = append(routes, path)
					}
				}
			}
		}
	}

	// 合并请求中的路由
	if len(req.Routes) > 0 {
		routes = append(routes, req.Routes...)
	}

	// 去重
	routeSet := make(map[string]bool)
	var uniqueRoutes []string
	for _, r := range routes {
		if !routeSet[r] {
			routeSet[r] = true
			uniqueRoutes = append(uniqueRoutes, r)
		}
	}

	if len(uniqueRoutes) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{
			"code":    400,
			"message": "没有可用的路由进行Fuzz",
		})
		return
	}

	// 加载AI配置
	aiConfig := services.LoadAIConfigPublic()

	// 创建AI Fuzz生成器
	generator := services.NewAIFuzzGenerator(
		aiConfig.DeepSeekAPIKey,
		aiConfig.ZhipuAPIKey,
		aiConfig.ZhipuBaseURL,
	)

	// 生成Fuzz路径
	results, err := generator.GenerateFuzzPaths(uniqueRoutes)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"code":    500,
			"message": "生成Fuzz路径失败",
			"error":   err.Error(),
		})
		return
	}

	// 获取所有扁平化的路径
	allPaths := services.GetAllFuzzPaths(results)

	c.JSON(http.StatusOK, gin.H{
		"code":    200,
		"message": "success",
		"data": gin.H{
			"results":     results,
			"all_paths":   allPaths,
			"total_paths": len(allPaths),
			"base_routes": len(uniqueRoutes),
		},
	})
}

// GetSensitiveInfo 获取任务的敏感信息发现结果
func (h *FileLeakHandler) GetSensitiveInfo(c *gin.Context) {
	taskID := c.Param("id")
	category := c.Query("category")

	query := h.db.Model(&models.SensitiveInfo{}).Where("task_id = ?", taskID)
	if category != "" {
		query = query.Where("category = ?", category)
	}

	var results []models.SensitiveInfo
	query.Order("CASE risk_level WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END, created_at DESC").Find(&results)

	// 按类别分组
	grouped := make(map[string][]models.SensitiveInfo)
	for _, r := range results {
		grouped[r.Category] = append(grouped[r.Category], r)
	}

	// 统计各风险等级数量
	riskStats := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0}
	for _, r := range results {
		riskStats[r.RiskLevel]++
	}

	c.JSON(http.StatusOK, gin.H{
		"code":    200,
		"message": "success",
		"data": gin.H{
			"results":    results,
			"grouped":    grouped,
			"count":      len(results),
			"risk_stats": riskStats,
		},
	})
}
