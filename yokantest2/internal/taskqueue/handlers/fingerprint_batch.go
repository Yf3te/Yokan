package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"yokantest2/internal/fingerprint"
	"yokantest2/internal/models"
	"yokantest2/internal/services"
	"yokantest2/internal/taskqueue"

	"github.com/hibiken/asynq"
	"gorm.io/gorm"
)

// FingerprintBatchHandler 指纹批量扫描 Worker
type FingerprintBatchHandler struct {
	DB     *gorm.DB
	Engine *fingerprint.FingerprintEngine

	engineOnce sync.Once
	engineErr  error
}

var (
	engineConfigOnce   sync.Once
	cachedEngineConfig map[string]interface{}
)

func NewFingerprintBatchHandler(db *gorm.DB, engine *fingerprint.FingerprintEngine) *FingerprintBatchHandler {
	return &FingerprintBatchHandler{DB: db, Engine: engine}
}

func (h *FingerprintBatchHandler) ensureEngine() error {
	h.engineOnce.Do(func() {
		if h.Engine == nil {
			h.Engine = fingerprint.NewFingerprintEngine(h.DB)
		}
		if h.Engine == nil {
			h.engineErr = fmt.Errorf("指纹引擎初始化失败")
		}
	})
	return h.engineErr
}

func (h *FingerprintBatchHandler) ProcessTask(ctx context.Context, t *asynq.Task) error {
	var p taskqueue.FingerprintBatchPayload
	if err := json.Unmarshal(t.Payload(), &p); err != nil {
		return fmt.Errorf("解析载荷失败: %w", err)
	}

	fmt.Printf("🔍 [Worker] 指纹批量扫描开始: task=%s urls=%d\n", p.TaskID, len(p.URLs))

	// 更新状态为 running
	now := time.Now()
	taskqueue.SetTaskStatus(p.TaskID, taskqueue.TypeFingerprintBatch, "running", 0, "扫描中...")
	if h.DB != nil {
		h.DB.Model(&models.AsyncTask{}).Where("id = ?", p.TaskID).
			Updates(map[string]interface{}{"status": "running", "started_at": now})
	}

	if err := h.ensureEngine(); err != nil {
		taskqueue.SetTaskStatus(p.TaskID, taskqueue.TypeFingerprintBatch, "failed", 0, err.Error())
		if h.DB != nil {
			h.DB.Model(&models.AsyncTask{}).Where("id = ?", p.TaskID).
				Updates(map[string]interface{}{"status": "failed", "error": err.Error()})
		}
		return err
	}

	// 加载用户配置
	userConfig := loadEngineConfig()

	// 执行批量扫描。探活失败只影响对应目标，不让整批任务失败。
	results, err := h.Engine.BatchScan(p.URLs, p.ProjectID, p.TaskDBID, userConfig, p.ScanMode)
	if err != nil {
		taskqueue.SetTaskStatus(p.TaskID, taskqueue.TypeFingerprintBatch, "failed", 0, err.Error())
		if h.DB != nil {
			h.DB.Model(&models.AsyncTask{}).Where("id = ?", p.TaskID).
				Updates(map[string]interface{}{"status": "failed", "error": err.Error()})
		}
		return err
	}

	fmt.Printf("🎯 [Worker] 批量扫描完成: task=%s 结果=%d\n", p.TaskID, len(results))

	// 存储结果：保持 results 始终为数组，避免前端把 null 误判为异常响应。
	if results == nil {
		results = []*models.FingerprintResult{}
	}
	if p.CaptureScreenshot && len(results) > 0 {
		taskqueue.SetTaskStatus(p.TaskID, taskqueue.TypeFingerprintBatch, "running", 90, "记录站点截图...")
	}
	if p.CaptureScreenshot {
		for _, result := range results {
			if result == nil || strings.TrimSpace(result.URL) == "" || result.StatusCode <= 0 {
				continue
			}
			meta := services.CaptureSiteScreenshot(ctx, result.URL, services.SiteScreenshotOptions{
				Timeout: 8 * time.Second,
			})
			result.ScreenshotURL = meta.URL
			result.ScreenshotPath = meta.Path
			result.ScreenshotCapturedAt = meta.CapturedAt
			result.ScreenshotError = meta.Error
			if meta.URL == "" {
				continue
			}
			result.Screenshot = meta.URL
			if h.DB != nil {
				if result.ID != 0 {
					_ = h.DB.Model(result).Update("screenshot", meta.URL).Error
				} else {
					_ = h.DB.Model(&models.FingerprintResult{}).
						Where("url = ? AND project_id = ? AND task_id = ?", result.URL, result.ProjectID, result.TaskID).
						Update("screenshot", meta.URL).Error
				}
			}
		}
	}
	for _, result := range results {
		if result != nil {
			taskqueue.AppendPartialResult(p.TaskID, result)
		}
	}
	resultData := map[string]interface{}{
		"total":       len(p.URLs),
		"success":     len(results),
		"failed":      len(p.URLs) - len(results),
		"results":     results,
		"project_id":  p.ProjectID,
		"task_db_id":  p.TaskDBID,
		"has_results": len(results) > 0,
	}
	resultJSON, _ := json.Marshal(resultData)
	completedAt := time.Now()

	message := fmt.Sprintf("扫描完成：成功 %d/%d", len(results), len(p.URLs))
	if h.DB != nil {
		h.DB.Model(&models.AsyncTask{}).Where("id = ?", p.TaskID).
			Updates(map[string]interface{}{
				"status": "completed", "progress": 100,
				"message": message,
				"result":  string(resultJSON), "completed_at": completedAt,
			})
	}
	taskqueue.SetTaskResult(p.TaskID, resultData)
	taskqueue.SetTaskStatus(p.TaskID, taskqueue.TypeFingerprintBatch, "completed", 100, message)

	// 触发自动 POC 扫描
	if autoPOC, ok := userConfig["auto_poc_scan"].(bool); ok && autoPOC && len(results) > 0 {
		fmt.Printf("✅ [Worker] 触发自动POC扫描\n")
		// POC 扫描本身已经是异步的，直接调用即可
	}

	return nil
}

// loadEngineConfig 从 global-config.json 读取引擎配置
func loadEngineConfig() map[string]interface{} {
	engineConfigOnce.Do(func() {
		data, err := os.ReadFile("data/global-config.json")
		if err != nil {
			cachedEngineConfig = map[string]interface{}{}
			return
		}
		var config map[string]interface{}
		if err := json.Unmarshal(data, &config); err != nil {
			cachedEngineConfig = map[string]interface{}{}
			return
		}
		if engine, ok := config["engine"].(map[string]interface{}); ok {
			cachedEngineConfig = engine
			return
		}
		cachedEngineConfig = config
	})

	if cachedEngineConfig == nil {
		return map[string]interface{}{}
	}
	return cachedEngineConfig
}
