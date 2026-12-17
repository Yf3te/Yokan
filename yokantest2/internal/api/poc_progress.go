package api

import (
	"sync"
	"time"
)

// POCImportProgress POC导入进度
type POCImportProgress struct {
	TaskID       string         `json:"task_id"`
	Status       string         `json:"status"` // processing, completed, failed
	Total        int            `json:"total"`
	Processed    int            `json:"processed"`
	Success      int            `json:"success"`
	Failed       int            `json:"failed"`
	Skipped      int            `json:"skipped"`
	Percentage   float64        `json:"percentage"`
	CurrentFile  string         `json:"current_file"`
	Message      string         `json:"message"`
	Errors       []string       `json:"errors,omitempty"`
	ErrorSummary map[string]int `json:"error_summary,omitempty"` // 错误统计汇总
	StartTime    time.Time      `json:"start_time"`
	EndTime      *time.Time     `json:"end_time,omitempty"`
}

// POCProgressManager 进度管理器
type POCProgressManager struct {
	progressMap map[string]*POCImportProgress
	mu          sync.RWMutex
}

var globalProgressManager = &POCProgressManager{
	progressMap: make(map[string]*POCImportProgress),
}

// CreateProgress 创建新的进度任务
func (pm *POCProgressManager) CreateProgress(taskID string) *POCImportProgress {
	pm.mu.Lock()
	defer pm.mu.Unlock()

	progress := &POCImportProgress{
		TaskID:    taskID,
		Status:    "processing",
		StartTime: time.Now(),
	}
	pm.progressMap[taskID] = progress
	return progress
}

// UpdateProgress 更新进度
func (pm *POCProgressManager) UpdateProgress(taskID string, total, processed, success, failed, skipped int, currentFile string) {
	pm.mu.Lock()
	defer pm.mu.Unlock()

	if progress, exists := pm.progressMap[taskID]; exists {
		progress.Total = total
		progress.Processed = processed
		progress.Success = success
		progress.Failed = failed
		progress.Skipped = skipped
		progress.CurrentFile = currentFile

		if total > 0 {
			progress.Percentage = float64(processed) / float64(total) * 100
		}
	}
}

// CompleteProgress 完成进度
func (pm *POCProgressManager) CompleteProgress(taskID string, success, failed, skipped int, errors []string) {
	pm.mu.Lock()
	defer pm.mu.Unlock()

	if progress, exists := pm.progressMap[taskID]; exists {
		progress.Status = "completed"
		progress.Success = success
		progress.Failed = failed
		progress.Skipped = skipped
		progress.Percentage = 100
		progress.Errors = errors
		now := time.Now()
		progress.EndTime = &now
		progress.Message = "导入完成"
	}
}

// CompleteProgressWithStats 使用ImportStats标记任务完成
func (pm *POCProgressManager) CompleteProgressWithStats(taskID string, stats *ImportStats) {
	pm.mu.Lock()
	defer pm.mu.Unlock()

	if progress, exists := pm.progressMap[taskID]; exists {
		progress.Status = "completed"
		progress.Total = stats.Total
		progress.Processed = stats.Total
		progress.Success = stats.Success
		progress.Failed = stats.Failed
		progress.Skipped = stats.Skipped
		progress.Percentage = 100.0
		progress.Message = "导入完成"
		progress.ErrorSummary = stats.ErrorSummary // 添加错误统计
		now := time.Now()
		progress.EndTime = &now
	}
}

// FailProgress 标记失败
func (pm *POCProgressManager) FailProgress(taskID string, message string) {
	pm.mu.Lock()
	defer pm.mu.Unlock()

	if progress, exists := pm.progressMap[taskID]; exists {
		progress.Status = "failed"
		progress.Message = message
		now := time.Now()
		progress.EndTime = &now
	}
}

// GetProgress 获取进度
func (pm *POCProgressManager) GetProgress(taskID string) *POCImportProgress {
	pm.mu.RLock()
	defer pm.mu.RUnlock()

	return pm.progressMap[taskID]
}

// CleanupOldProgress 清理旧的进度记录（超过1小时）
func (pm *POCProgressManager) CleanupOldProgress() {
	pm.mu.Lock()
	defer pm.mu.Unlock()

	cutoff := time.Now().Add(-1 * time.Hour)
	for taskID, progress := range pm.progressMap {
		if progress.EndTime != nil && progress.EndTime.Before(cutoff) {
			delete(pm.progressMap, taskID)
		}
	}
}
