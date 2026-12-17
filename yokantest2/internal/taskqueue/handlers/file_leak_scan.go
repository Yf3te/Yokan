package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hibiken/asynq"
	"gorm.io/gorm"

	"yokantest2/internal/database"
	"yokantest2/internal/models"
	"yokantest2/internal/services"
	"yokantest2/internal/taskqueue"
	"yokantest2/internal/utils"
)

// FileLeakScanHandler 在 yokan-worker 中执行 /misc-tools/file-leak 扫描。
// API 进程只负责创建任务和入队，扫描日志、目标并发、结果落库都在这里发生。
type FileLeakScanHandler struct {
	DB *gorm.DB
}

func NewFileLeakScanHandler(db *gorm.DB) *FileLeakScanHandler {
	return &FileLeakScanHandler{DB: db}
}

func (h *FileLeakScanHandler) ProcessTask(ctx context.Context, t *asynq.Task) error {
	var p taskqueue.FileLeakScanPayload
	if err := json.Unmarshal(t.Payload(), &p); err != nil {
		return fmt.Errorf("解析文件泄露扫描载荷失败: %w", err)
	}
	if p.TaskID == 0 {
		return fmt.Errorf("文件泄露扫描 task_id 为空")
	}
	if h.DB == nil {
		return fmt.Errorf("数据库未初始化")
	}

	progressKey := strconv.FormatUint(uint64(p.TaskID), 10)
	defer h.ackParentAttackExecutionStop(p.TaskID)
	startedAt := time.Now()
	fmt.Printf("🚀 [Worker][文件泄露] 开始任务: task=%d targets=%d modes=%v global=%d concurrency=%d\n",
		p.TaskID, len(p.TargetURLs), p.ScanModes, p.GlobalConcurrency, p.Concurrency)
	taskqueue.AppendTaskEvent(progressKey, "log", "info", "worker", fmt.Sprintf("文件泄漏扫描开始：目标 %d 个，模式 %v", len(p.TargetURLs), p.ScanModes), map[string]interface{}{
		"task_type":          taskqueue.TypeFileLeakScan,
		"total_targets":      len(p.TargetURLs),
		"global_concurrency": p.GlobalConcurrency,
		"mode_concurrency":   p.Concurrency,
	})

	h.ensureSchema()
	if h.isStopRequested(p.TaskID) {
		actualCount := h.countResults(p.TaskID)
		fmt.Printf("⏹️ [Worker][文件泄露] 任务启动前已停止: task=%d db_results=%d\n", p.TaskID, actualCount)
		h.DB.Model(&models.FileLeakScanTask{}).Where("id = ?", p.TaskID).Updates(map[string]interface{}{
			"status":         "stopped",
			"progress":       100,
			"verified_paths": actualCount,
		})
		taskqueue.SetTaskStatus(progressKey, taskqueue.TypeFileLeakScan, "stopped", 100, fmt.Sprintf("扫描已中止，已保存 %d 条结果", actualCount))
		taskqueue.SetTaskMetrics(progressKey, map[string]interface{}{"status": "stopped", "progress": 100, "total_found": actualCount})
		return nil
	}
	taskqueue.SetTaskStatus(progressKey, taskqueue.TypeFileLeakScan, "running", 0, "文件泄露扫描运行中")
	taskqueue.SetTaskMetrics(progressKey, map[string]interface{}{
		"status":            "running",
		"progress":          0,
		"total_targets":     len(p.TargetURLs),
		"completed_targets": 0,
		"total_found":       0,
	})
	h.DB.Model(&models.FileLeakScanTask{}).Where("id = ?", p.TaskID).Updates(map[string]interface{}{
		"status":    "running",
		"progress":  0,
		"error_msg": "",
	})

	if len(p.TargetURLs) == 0 {
		err := fmt.Errorf("目标 URL 为空")
		h.markFailed(progressKey, p.TaskID, err)
		return err
	}

	if p.GlobalConcurrency <= 0 {
		p.GlobalConcurrency = 80
	}
	if p.Concurrency <= 0 {
		p.Concurrency = 200
	}
	if p.TargetTimeout <= 0 {
		p.TargetTimeout = 600
	}
	if p.RequestTimeout <= 0 {
		p.RequestTimeout = 8
	}
	if p.MaxDepth <= 0 {
		p.MaxDepth = 3
	}
	if len(p.ScanModes) == 0 {
		p.ScanModes = []string{"wayback", "crawler", "smart_dict", "backup"}
	}

	workerCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	scanner := services.NewFileLeakScannerWithProxyConfig(h.DB, proxyConfigFromSnapshot(p.ProxyConfig))
	defer scanner.Close()
	scanner.SetCancelChecker(h.cachedStopChecker(2 * time.Second))
	scanner.SetProgressReporter(func(stage, message string, data map[string]interface{}) {
		if data == nil {
			data = map[string]interface{}{}
		}
		data["task_type"] = taskqueue.TypeFileLeakScan
		taskqueue.AppendTaskEvent(progressKey, "log", "info", stage, message, data)
	})
	if len(p.CustomDict) > 0 {
		category := p.DictCategory
		if category == "" {
			category = "custom"
		}
		if err := scanner.AddCustomPathsToDict(p.CustomDict, category); err != nil {
			fmt.Printf("⚠️ [Worker][文件泄露] 添加自定义字典失败: task=%d err=%v\n", p.TaskID, err)
		}
	}
	if p.CustomHeaders != "" {
		scanner.SetCustomHeaders(p.CustomHeaders)
	}
	if p.BaseApiPath != "" {
		scanner.SetBaseApiPath(p.BaseApiPath)
	}

	globalSem := make(chan struct{}, p.GlobalConcurrency)
	var wg sync.WaitGroup
	var totalCount int64
	var completedCount int64
	var firstErr atomic.Value
	var stopRequested atomic.Bool

	for _, target := range p.TargetURLs {
		if err := workerCtx.Err(); err != nil {
			break
		}
		if h.isStopRequested(p.TaskID) {
			stopRequested.Store(true)
			cancel()
			break
		}

		target := target
		wg.Add(1)
		select {
		case globalSem <- struct{}{}:
		case <-workerCtx.Done():
			wg.Done()
			continue
		}

		go func() {
			defer wg.Done()
			defer func() { <-globalSem }()

			if h.isStopRequested(p.TaskID) {
				stopRequested.Store(true)
				cancel()
				return
			}

			fmt.Printf("🎯 [Worker][文件泄露] 扫描目标开始: task=%d target=%s\n", p.TaskID, target)
			taskqueue.AppendTaskEvent(progressKey, "log", "info", "target", fmt.Sprintf("目标开始：%s", target), map[string]interface{}{
				"task_type": taskqueue.TypeFileLeakScan,
				"target":    target,
			})
			targetCtx, targetCancel := context.WithTimeout(workerCtx, time.Duration(p.TargetTimeout)*time.Second)
			defer targetCancel()

			results, finalURL, err := scanner.ExecuteScan(
				targetCtx,
				target,
				p.ScanModes,
				p.MaxDepth,
				p.Concurrency,
				p.VerifyFiles,
				p.RequestTimeout,
				p.ExcludeExtensions,
				p.ExcludeStatusCodes,
				p.EnableAIFilter,
				false,
				p.TaskID,
			)
			if err != nil {
				if workerCtx.Err() != nil || ctx.Err() != nil || h.isStopRequested(p.TaskID) {
					stopRequested.Store(true)
					cancel()
					fmt.Printf("⏹️ [Worker][文件泄露] 目标被中止: task=%d target=%s err=%v\n", p.TaskID, target, err)
					return
				}
				level := "error"
				message := fmt.Sprintf("目标失败：%s：%v", target, err)
				benignTargetErr := isBenignFileLeakTargetError(err) || targetCtx.Err() != nil
				if benignTargetErr {
					level = "warn"
					message = fmt.Sprintf("目标超时：%s：%v（已保留已落库结果，继续后续目标）", target, err)
					fmt.Printf("⏱️ [Worker][文件泄露] 目标超时但任务继续: task=%d target=%s err=%v\n", p.TaskID, target, err)
				} else {
					fmt.Printf("❌ [Worker][文件泄露] 目标扫描失败: task=%d target=%s err=%v\n", p.TaskID, target, err)
				}
				taskqueue.AppendTaskEvent(progressKey, "log", level, "target", message, map[string]interface{}{
					"task_type": taskqueue.TypeFileLeakScan,
					"target":    target,
				})
				if !benignTargetErr && firstErr.Load() == nil {
					firstErr.Store(err)
				}
				newCompleted := atomic.AddInt64(&completedCount, 1)
				progress := float64(newCompleted) / float64(len(p.TargetURLs)) * 100
				actualCount := h.countResults(p.TaskID)
				taskqueue.SetTaskStatus(progressKey, taskqueue.TypeFileLeakScan, "running", progress,
					fmt.Sprintf("%d/%d 目标已处理，已保存 %d 条结果", newCompleted, len(p.TargetURLs), actualCount))
				taskqueue.SetTaskMetrics(progressKey, map[string]interface{}{
					"status":            "running",
					"progress":          progress,
					"total_targets":     len(p.TargetURLs),
					"completed_targets": newCompleted,
					"total_found":       actualCount,
					"last_target":       target,
				})
				h.DB.Model(&models.FileLeakScanTask{}).Where("id = ?", p.TaskID).Updates(map[string]interface{}{
					"progress":       int(progress),
					"verified_paths": actualCount,
				})
				return
			}

			if finalURL != "" && finalURL != target {
				if err := h.DB.Model(&models.FileLeakScanTask{}).Where("id = ?", p.TaskID).Update("final_url", finalURL).Error; err != nil {
					fmt.Printf("⚠️ [Worker][文件泄露] 更新 final_url 失败: task=%d err=%v\n", p.TaskID, err)
				}
				fmt.Printf("🔄 [Worker][文件泄露] 重定向: task=%d %s -> %s\n", p.TaskID, target, finalURL)
			}

			newCompleted := atomic.AddInt64(&completedCount, 1)
			newTotal := atomic.AddInt64(&totalCount, int64(len(results)))
			progress := float64(newCompleted) / float64(len(p.TargetURLs)) * 100
			actualCount := h.countResults(p.TaskID)
			taskqueue.SetTaskStatus(progressKey, taskqueue.TypeFileLeakScan, "running", progress,
				fmt.Sprintf("%d/%d 目标完成，已保存 %d 条结果", newCompleted, len(p.TargetURLs), actualCount))
			taskqueue.SetTaskMetrics(progressKey, map[string]interface{}{
				"status":            "running",
				"progress":          progress,
				"total_targets":     len(p.TargetURLs),
				"completed_targets": newCompleted,
				"total_found":       actualCount,
				"last_target":       target,
			})
			taskqueue.AppendTaskEvent(progressKey, "log", "info", "target", fmt.Sprintf("目标完成：%s，%d/%d，已保存 %d 条", target, newCompleted, len(p.TargetURLs), actualCount), map[string]interface{}{
				"task_type":         taskqueue.TypeFileLeakScan,
				"target":            target,
				"completed_targets": newCompleted,
				"total_targets":     len(p.TargetURLs),
				"total_found":       actualCount,
				"progress":          progress,
			})
			h.DB.Model(&models.FileLeakScanTask{}).Where("id = ?", p.TaskID).Updates(map[string]interface{}{
				"progress":       int(progress),
				"verified_paths": actualCount,
			})
			fmt.Printf("✅ [Worker][文件泄露] 目标完成: task=%d target=%s returned=%d accumulated=%d db=%d\n",
				p.TaskID, target, len(results), newTotal, actualCount)
		}()
	}

	wg.Wait()

	actualCount := h.countResults(p.TaskID)
	duration := time.Since(startedAt).Round(time.Millisecond).String()
	if stopRequested.Load() || h.isStopRequested(p.TaskID) || ctx.Err() != nil {
		fmt.Printf("⏹️ [Worker][文件泄露] 任务停止: task=%d db_results=%d duration=%s\n", p.TaskID, actualCount, duration)
		h.DB.Model(&models.FileLeakScanTask{}).Where("id = ?", p.TaskID).Updates(map[string]interface{}{
			"status":         "stopped",
			"progress":       100,
			"verified_paths": actualCount,
		})
		taskqueue.SetTaskStatus(progressKey, taskqueue.TypeFileLeakScan, "stopped", 100, fmt.Sprintf("扫描已中止，已保存 %d 条结果", actualCount))
		taskqueue.SetTaskMetrics(progressKey, map[string]interface{}{"status": "stopped", "progress": 100, "total_found": actualCount, "duration": duration})
		return nil
	}

	if loadedErr := firstErr.Load(); loadedErr != nil && actualCount == 0 {
		err := loadedErr.(error)
		h.markFailed(progressKey, p.TaskID, err)
		return err
	}

	fmt.Printf("✅ [Worker][文件泄露] 任务完成: task=%d db_results=%d duration=%s\n", p.TaskID, actualCount, duration)
	h.DB.Model(&models.FileLeakScanTask{}).Where("id = ?", p.TaskID).Updates(map[string]interface{}{
		"status":         "completed",
		"progress":       100,
		"verified_paths": actualCount,
	})
	taskqueue.SetTaskStatus(progressKey, taskqueue.TypeFileLeakScan, "completed", 100, fmt.Sprintf("扫描完成，共保存 %d 条结果", actualCount))
	taskqueue.SetTaskMetrics(progressKey, map[string]interface{}{
		"status":            "completed",
		"progress":          100,
		"total_targets":     len(p.TargetURLs),
		"completed_targets": completedCount,
		"total_found":       actualCount,
		"duration":          duration,
	})
	taskqueue.SetTaskResult(progressKey, map[string]interface{}{
		"task_id":      p.TaskID,
		"total_found":  actualCount,
		"target_count": len(p.TargetURLs),
		"duration":     duration,
	})
	return nil
}

func proxyConfigFromSnapshot(snapshot *taskqueue.ProxyConfigSnapshot) *utils.ProxyConfig {
	if snapshot == nil {
		return nil
	}
	return &utils.ProxyConfig{
		Configured: snapshot.Configured,
		Enabled:    snapshot.Enabled,
		HTTPProxy:  snapshot.HTTPProxy,
		HTTPSProxy: snapshot.HTTPSProxy,
	}
}

func (h *FileLeakScanHandler) markFailed(progressKey string, taskID uint, err error) {
	errMsg := err.Error()
	fmt.Printf("❌ [Worker][文件泄露] 任务失败: task=%d err=%v\n", taskID, err)
	h.DB.Model(&models.FileLeakScanTask{}).Where("id = ?", taskID).Updates(map[string]interface{}{
		"status":    "failed",
		"error_msg": errMsg,
	})
	taskqueue.SetTaskStatus(progressKey, taskqueue.TypeFileLeakScan, "failed", 0, errMsg)
	taskqueue.SetTaskMetrics(progressKey, map[string]interface{}{"status": "failed", "message": errMsg})
}

func (h *FileLeakScanHandler) countResults(taskID uint) int64 {
	var count int64
	if taskID == 0 || h.DB == nil {
		return 0
	}
	if err := h.DB.Model(&models.FileLeakResult{}).Where("task_id = ?", taskID).Count(&count).Error; err != nil {
		fmt.Printf("⚠️ [Worker][文件泄露] 统计结果失败: task=%d err=%v\n", taskID, err)
	}
	return count
}

// ackParentAttackExecutionStop lets the child worker durably acknowledge a
// parent stop after every file-leak child has reached a terminal state.
func (h *FileLeakScanHandler) ackParentAttackExecutionStop(childTaskID uint) {
	if h == nil || h.DB == nil || childTaskID == 0 {
		return
	}
	var child models.FileLeakScanTask
	if err := h.DB.Select("id", "parent_task_id", "project_id").First(&child, childTaskID).Error; err != nil {
		return
	}
	parentExecutionID := strings.TrimSpace(child.ParentTaskID)
	if parentExecutionID == "" {
		return
	}

	var activeChildren int64
	if err := h.DB.Model(&models.FileLeakScanTask{}).
		Where("parent_task_id = ? AND status NOT IN ?", parentExecutionID, []string{"completed", "failed", "stopped", "cancelled", "canceled"}).
		Count(&activeChildren).Error; err != nil || activeChildren > 0 {
		return
	}

	now := time.Now()
	message := "文件泄露子任务已全部退出，Worker 已确认执行停止"
	var parent models.AttackExecution
	if err := h.DB.Select("id", "exec_uid", "project_id", "status", "progress").
		Where("exec_uid = ? AND status IN ?", parentExecutionID, []string{"stopping", "force_stopping"}).
		First(&parent).Error; err != nil {
		return
	}
	result := h.DB.Model(&models.AttackExecution{}).
		Where("id = ? AND status = ?", parent.ID, parent.Status).
		Updates(map[string]interface{}{
			"status":        "stopped",
			"end_time":      &now,
			"error_message": message,
		})
	if result.Error != nil || result.RowsAffected == 0 {
		return
	}

	if parent.ProjectID > 0 {
		_ = h.DB.Exec(
			"UPDATE projects SET status = ?, current_step = ? WHERE id = ? AND latest_execution_id = ?",
			"stopped", "执行已停止", parent.ProjectID, parentExecutionID,
		).Error
	}
	taskqueue.SetTaskStatus(parentExecutionID, taskqueue.TypeAttackChain, "stopped", parent.Progress, message)
	taskqueue.AppendTaskEvent(parentExecutionID, "log", "warn", "control", message, map[string]interface{}{
		"task_type":     taskqueue.TypeAttackChain,
		"child_task_id": childTaskID,
	})
	if control, requested, err := taskqueue.GetExecutionControl(parentExecutionID); err == nil && requested && control.RequestID != "" {
		_, _ = taskqueue.ClearExecutionControlIfRequestID(parentExecutionID, control.RequestID)
	}
}

func (h *FileLeakScanHandler) cachedStopChecker(ttl time.Duration) services.FileLeakCancelChecker {
	var mu sync.Mutex
	var lastCheck time.Time
	var lastValue bool
	if ttl <= 0 {
		ttl = time.Second
	}
	return func(taskID uint) bool {
		now := time.Now()
		mu.Lock()
		defer mu.Unlock()
		if !lastCheck.IsZero() && now.Sub(lastCheck) < ttl {
			return lastValue
		}
		lastValue = h.isStopRequested(taskID)
		lastCheck = now
		return lastValue
	}
}

func isBenignFileLeakTargetError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "context canceled") ||
		strings.Contains(msg, "context deadline exceeded") ||
		strings.Contains(msg, "deadline exceeded")
}

func (h *FileLeakScanHandler) isStopRequested(taskID uint) bool {
	if taskID == 0 || h.DB == nil {
		return false
	}
	var task models.FileLeakScanTask
	if err := h.DB.Select("status").First(&task, taskID).Error; err != nil {
		// 任务已被删除或数据库不可用时，保守停止，避免继续写入孤儿结果。
		return true
	}
	switch task.Status {
	case "stopping", "stopped", "cancelled", "canceled":
		return true
	default:
		return false
	}
}

func (h *FileLeakScanHandler) ensureSchema() {
	if h.DB == nil {
		return
	}
	if err := database.AutoMigrate(h.DB,
		&models.FileLeakScanTask{},
		&models.FileLeakResult{},
		&models.FileLeakDiscoveredRoute{},
		&models.FileLeakDict{},
		&models.SensitiveInfo{},
	); err != nil {
		fmt.Printf("⚠️ [Worker][文件泄露] 自动迁移失败: %v\n", err)
	}
	if h.DB.Migrator().HasTable(&models.FileLeakResult{}) {
		if err := h.DB.Exec("CREATE INDEX IF NOT EXISTS idx_file_leak_results_task_id_id ON file_leak_results(task_id, id)").Error; err != nil {
			fmt.Printf("⚠️ [Worker][文件泄露] 创建 task/id 索引失败: %v\n", err)
		}
	}
	m := h.DB.Migrator()
	if m.HasTable(&models.FileLeakScanTask{}) && !m.HasColumn(&models.FileLeakScanTask{}, "final_url") {
		if err := m.AddColumn(&models.FileLeakScanTask{}, "FinalURL"); err != nil {
			fmt.Printf("⚠️ [Worker][文件泄露] 补 final_url 列失败: %v\n", err)
		}
	}
}
